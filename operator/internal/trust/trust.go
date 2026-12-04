// Package trust loads and validates the trust configuration and verifies
// AccessGrant documents against it. It is pure Go with
// no I/O except the Load(path) helper.
package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ajahq/aja/operator/internal/passkey"
	"github.com/ajahq/aja/operator/internal/seal"
)

// Approver is one trusted approver in the trust configuration.
type Approver = passkey.Passkey

// Config is the trust configuration document.
type Config struct {
	Cluster string `json:"cluster"`
	// APIServer is the identity of this cluster's API server as it appears in
	// signed grants (grant.api_server). A grant naming another API server is
	// refused, so a grant signed for one cluster cannot be replayed on another
	// whose operator happens to share the cluster name.
	APIServer         string `json:"api_server"`
	RPID              string `json:"rp_id"`
	Origin            string `json:"origin"`
	IdentityNamespace string `json:"identity_namespace"`
	RequiredApprovals int    `json:"required_approvals"`
	MaxTTLSeconds     int    `json:"max_ttl_seconds"`
	// MaxApprovalWindowSeconds caps how long a signed grant may live: the
	// window is approval_expires_at - created_at. Absent (or 0) means
	// DefaultMaxApprovalWindowSeconds.
	MaxApprovalWindowSeconds int                            `json:"max_approval_window_seconds"`
	Approvers                []Approver                     `json:"approvers"`
	Namespaces               map[string]map[string][]string `json:"namespaces"`
	// OperatorNamespace is the operator's own namespace, which may not be a
	// ceiling or the identity namespace. It is optional in the file; the
	// operator fills it in from its own namespace (see LoadFor).
	OperatorNamespace string `json:"operator_namespace"`
}

// Ceiling entries the trust file may not grant, whatever it says: each one
// lets a grant reach past its own ceiling (write RBAC, mint credentials, run
// code in or proxy through other workloads).
var (
	deniedVerbs     = map[string]bool{"escalate": true, "bind": true, "impersonate": true}
	deniedResources = map[string]bool{
		"roles": true, "rolebindings": true, "clusterroles": true, "clusterrolebindings": true,
		"serviceaccounts/token": true, "secrets": true,
		"pods/exec": true, "pods/attach": true, "pods/portforward": true, "nodes/proxy": true,
	}
	deniedGroups = map[string]bool{"rbac.authorization.k8s.io": true, "certificates.k8s.io": true}
)

// grantIDPattern is the only grant id shape the operator accepts: what aja
// generates ("req_" + lower-case base32). Object names derive from the id, so
// a looser shape would let two ids share a name ("req_ab12" and "ab12") or
// an id contain "-" and derive differently at issue and at expiry.
var grantIDPattern = regexp.MustCompile(`^req_[a-z0-9]{1,40}$`)

// credentialIDPattern is the shape of a WebAuthn credential id as stored in
// the trust file: base64url characters, bounded (the spec allows up to 1023
// bytes; the operator accepts a little more text than that).
var credentialIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

const maxCredentialIDLen = 1400

// Bounds on a grant's approvals_required and of the approval window cap and of the tolerated clock skew between
// aja and the operator.
const (
	// DefaultMaxApprovalWindowSeconds is the cap used when the trust
	// configuration does not set max_approval_window_seconds.
	DefaultMaxApprovalWindowSeconds = 3600
	// MinMaxApprovalWindowSeconds and MaxMaxApprovalWindowSeconds bound the
	// configured cap; a value outside them is a configuration error.
	MinMaxApprovalWindowSeconds = 60
	MaxMaxApprovalWindowSeconds = 86400
	// MaxCreatedAtSkewSeconds is how far in the future created_at may be:
	// beyond it the grant document is not believable.
	MaxCreatedAtSkewSeconds = 300
)

// Load reads the trust configuration from path and validates it.
func Load(path string) (*Config, error) { return LoadFor(path, "") }

// LoadFor is Load for an operator running in namespace operatorNS (empty when
// unknown): the ceiling may not include that namespace either, and an
// operator_namespace in the file must agree with it.
func LoadFor(path, operatorNS string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if operatorNS != "" {
		if cfg.OperatorNamespace != "" && cfg.OperatorNamespace != operatorNS {
			return nil, fmt.Errorf("operator_namespace %q is not the operator's namespace %q", cfg.OperatorNamespace, operatorNS)
		}
		cfg.OperatorNamespace = operatorNS
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks the trust configuration.
func (cfg *Config) Validate() error {
	if cfg.Cluster == "" {
		return errors.New("cluster must not be empty")
	}
	if cfg.APIServer == "" {
		return errors.New("api_server must not be empty")
	}
	if !strings.HasPrefix(cfg.APIServer, "https://") {
		return errors.New("api_server must start with https://")
	}
	if cfg.RPID == "" {
		return errors.New("rp_id must not be empty")
	}
	if cfg.Origin == "" {
		return errors.New("origin must not be empty")
	}
	if !strings.HasPrefix(cfg.Origin, "https://") {
		return errors.New("origin must start with https://")
	}
	if cfg.IdentityNamespace == "" {
		return errors.New("identity_namespace must not be empty")
	}
	if cfg.RequiredApprovals < 1 {
		return errors.New("required_approvals must be >= 1")
	}
	names := make(map[string]bool)
	creds := make(map[string]string)
	for _, a := range cfg.Approvers {
		// An approver is named (the name is the quorum identity: one person
		// with two passkeys shares a name) and has a well-formed credential id.
		if strings.TrimSpace(a.Name) == "" {
			return errors.New("approver name must not be empty")
		}
		if len(a.CredentialID) > maxCredentialIDLen || !credentialIDPattern.MatchString(a.CredentialID) {
			return fmt.Errorf("approver %q: credential_id must be 1-1023 base64url characters", a.Name)
		}
		if prev, ok := creds[a.CredentialID]; ok {
			return fmt.Errorf("approvers %q and %q share credential_id", prev, a.Name)
		}
		creds[a.CredentialID] = a.Name
		names[a.Name] = true
		if _, err := passkey.ParseSPKI(a.PublicKeySPKI, a.Alg); err != nil {
			return fmt.Errorf("approver %q: %w", a.Name, err)
		}
	}
	if cfg.RequiredApprovals > len(names) {
		return fmt.Errorf("required_approvals %d exceeds %d distinct approvers", cfg.RequiredApprovals, len(names))
	}
	if cfg.MaxTTLSeconds < 600 || cfg.MaxTTLSeconds > 86400 {
		return errors.New("max_ttl_seconds must be between 600 and 86400")
	}
	// The approval window is capped by the operator, not by aja: an absent
	// value means the default, anything else must be in range.
	if cfg.MaxApprovalWindowSeconds == 0 {
		cfg.MaxApprovalWindowSeconds = DefaultMaxApprovalWindowSeconds
	}
	if cfg.MaxApprovalWindowSeconds < MinMaxApprovalWindowSeconds || cfg.MaxApprovalWindowSeconds > MaxMaxApprovalWindowSeconds {
		return fmt.Errorf("max_approval_window_seconds must be between %d and %d", MinMaxApprovalWindowSeconds, MaxMaxApprovalWindowSeconds)
	}
	if len(cfg.Namespaces) == 0 {
		return errors.New("namespaces must not be empty")
	}
	if cfg.OperatorNamespace != "" && cfg.IdentityNamespace == cfg.OperatorNamespace {
		return errors.New("identity_namespace must not be the operator's namespace")
	}
	for ns, resources := range cfg.Namespaces {
		// A grant in the identity namespace could reach other grants'
		// ServiceAccounts; one in the operator's namespace, its record.
		if ns == cfg.IdentityNamespace {
			return fmt.Errorf("namespace %q: the identity namespace must not be a ceiling", ns)
		}
		if cfg.OperatorNamespace != "" && ns == cfg.OperatorNamespace {
			return fmt.Errorf("namespace %q: the operator's namespace must not be a ceiling", ns)
		}
		if len(resources) == 0 {
			return fmt.Errorf("namespace %q must have at least one resource", ns)
		}
		for res, verbs := range resources {
			if res == "*" {
				return fmt.Errorf("namespace %q: resource must not be *", ns)
			}
			if err := checkDenied(res, verbs); err != nil {
				return fmt.Errorf("namespace %q: %w", ns, err)
			}
			for _, v := range verbs {
				if v == "*" {
					return fmt.Errorf("namespace %q: verb must not be *", ns)
				}
			}
		}
	}
	return nil
}

// checkDenied rejects a ceiling entry on the denylist. The key is aja's
// config form "resource" or "resource.api.group" (see resourceKey); a
// resource never contains ".", so the group is whatever follows the first.
func checkDenied(key string, verbs []string) error {
	res, group, _ := strings.Cut(key, ".")
	if deniedResources[res] {
		return fmt.Errorf("resource %q must not be granted", key)
	}
	if deniedGroups[group] {
		return fmt.Errorf("resource %q: API group %q must not be granted", key, group)
	}
	for _, v := range verbs {
		if deniedVerbs[v] {
			return fmt.Errorf("resource %q: verb %q must not be granted", key, v)
		}
	}
	return nil
}

// Rule is one RBAC rule in the grant document.
type Rule struct {
	APIGroup string   `json:"api_group"`
	Resource string   `json:"resource"`
	Verbs    []string `json:"verbs"`
	Names    []string `json:"names"`
}

// Grant is the decoded grant document. Bytes() returns
// the exact bytes shown to the approver; DigestHex() their SHA-256.
type Grant struct {
	Version           string   `json:"version"`
	ID                string   `json:"id"`
	Agent             string   `json:"agent"`
	Cluster           string   `json:"cluster"`
	APIServer         string   `json:"api_server"`
	Namespace         string   `json:"namespace"`
	ServiceAccount    string   `json:"service_account"`
	RBACRules         []Rule   `json:"rbac_rules"`
	TTLSeconds        int      `json:"ttl_seconds"`
	Reason            string   `json:"reason"`
	CreatedAt         int64    `json:"created_at"`
	ApprovalExpiresAt int64    `json:"approval_expires_at"`
	PolicyVersion     int      `json:"policy_version"`
	Rules             []string `json:"rules"`
	Decision          string   `json:"decision"`
	RecipientKey      string   `json:"recipient_key"`
	// ApprovalsRequired is the number of distinct approvers the matching rule
	// required when aja approved the request. It is inside the signed bytes,
	// so the approver saw it; the operator requires at least this many (and at
	// least its own required_approvals).
	ApprovalsRequired int `json:"approvals_required"`

	raw       []byte
	digestHex string
}

// Bytes returns the exact grant document bytes.
func (g *Grant) Bytes() []byte { return g.raw }

// DigestHex returns the hex SHA-256 of the grant bytes.
func (g *Grant) DigestHex() string { return g.digestHex }

// AcceptedGrantVersions lists the grant document versions the operator
// accepts. To change the format, add the new version here first and release;
// aja sends it only in a later release. Drop the old one only after that.
var AcceptedGrantVersions = []string{"aja/k8s-grant/4"}

func acceptedVersion(v string) bool { return slices.Contains(AcceptedGrantVersions, v) }

// unsupportedVersion reports whether raw names a grant version that is not
// accepted, with the status message for it. A grant that is not a JSON object
// or has no string "version" is not one: it is a malformed grant. It runs only
// after the strict parse failed or the version did not match, so it adds no
// work for a valid grant, and it trusts nothing: the grant is rejected either
// way, only the reason differs.
func unsupportedVersion(raw []byte) (string, bool) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return "", false
	}
	var v string
	if json.Unmarshal(doc["version"], &v) != nil || v == "" || acceptedVersion(v) {
		return "", false
	}
	shown := v
	if r := []rune(shown); len(r) > 64 {
		shown = string(r[:64]) + "..."
	}
	return fmt.Sprintf("grant format %q is not accepted; this operator accepts %s",
		shown, strings.Join(AcceptedGrantVersions, ", ")), true
}

// Bounds of a grant's approvals_required.
const (
	MinApprovalsRequired = 1
	MaxApprovalsRequired = 16
)

// Spec is the grant to verify: base64 grant bytes plus the passkey
// assertions.
type Spec struct {
	Grant     string // standard base64 of the grant document bytes
	Approvals []passkey.Assertion
}

// Error codes for grant verification.
const (
	ErrBadGrant              = "bad_grant"
	ErrUnsupportedVersion    = "unsupported_grant_version"
	ErrNameMismatch          = "name_mismatch"
	ErrWrongCluster          = "wrong_cluster"
	ErrNotHumanDecision      = "not_human_decision"
	ErrBadRecipientKey       = "bad_recipient_key"
	ErrOutsideCeiling        = "outside_ceiling"
	ErrTTLTooLong            = "ttl_too_long"
	ErrApprovalWindowExpired = "approval_window_expired"
	ErrApprovalWindowInvalid = "approval_window_invalid"
	ErrNotEnoughApprovals    = "not_enough_approvals"
)

// Err is a verification error carrying one of the codes above.
type Err struct {
	Code    string
	Message string // plain words for the status; empty for most codes
}

func (e *Err) Error() string { return "grant verification failed: " + e.Code }

// Message extracts the plain-words message of an error returned by Verify ("" if it has none).
func Message(err error) string {
	if e, ok := err.(*Err); ok {
		return e.Message
	}
	return ""
}

// Code extracts the error code from an error returned by Verify.
func Code(err error) string {
	if e, ok := err.(*Err); ok {
		return e.Code
	}
	return ""
}

// badGrantOrVersion is the error for a grant that failed the parse-level
// gate: unsupported_grant_version when it names a version that is not
// accepted, bad_grant otherwise.
func badGrantOrVersion(raw []byte) *Err {
	if msg, ok := unsupportedVersion(raw); ok {
		return &Err{Code: ErrUnsupportedVersion, Message: msg}
	}
	return &Err{Code: ErrBadGrant}
}

// Verify checks the grant, running the checks below in order: the first failure decides the error code.
func Verify(cfg *Config, name string, spec Spec, now time.Time) (*Grant, error) {
	raw, err := base64.StdEncoding.DecodeString(spec.Grant)
	if err != nil {
		return nil, &Err{Code: ErrBadGrant}
	}
	digest := sha256.Sum256(raw)

	// A grant of another format may not parse as this one, so a parse failure
	// also looks for a version that is not accepted.
	var g Grant
	if err := strictKeys(raw); err != nil {
		return nil, badGrantOrVersion(raw)
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, badGrantOrVersion(raw)
	}
	if !acceptedVersion(g.Version) {
		return nil, badGrantOrVersion(raw)
	}
	if g.ApprovalsRequired < MinApprovalsRequired || g.ApprovalsRequired > MaxApprovalsRequired {
		return nil, &Err{Code: ErrBadGrant}
	}
	if !grantIDPattern.MatchString(g.ID) {
		return nil, &Err{Code: ErrBadGrant}
	}

	// metadata.name is the grant id with "_" replaced by "-" (Kubernetes
	// names cannot contain "_").
	if name != strings.ReplaceAll(g.ID, "_", "-") {
		return nil, &Err{Code: ErrNameMismatch}
	}

	wantSA := cfg.IdentityNamespace + "/aja-" + strings.TrimPrefix(g.ID, "req_")
	if g.Cluster != cfg.Cluster || g.ServiceAccount != wantSA {
		return nil, &Err{Code: ErrWrongCluster}
	}
	// The API server the approver was shown must be this cluster's.
	if strings.TrimRight(g.APIServer, "/") != strings.TrimRight(cfg.APIServer, "/") {
		return nil, &Err{Code: ErrBadGrant}
	}

	if g.Decision != "approve" {
		return nil, &Err{Code: ErrNotHumanDecision}
	}

	// The key must be one a token can safely be sealed to (32 bytes, not a
	// low-order point).
	if _, err := seal.ParseRecipient(g.RecipientKey); err != nil {
		return nil, &Err{Code: ErrBadRecipientKey}
	}

	if err := checkCeiling(cfg, &g); err != nil {
		return nil, err
	}

	if g.TTLSeconds < 60 || g.TTLSeconds > cfg.MaxTTLSeconds {
		return nil, &Err{Code: ErrTTLTooLong}
	}

	if now.Unix() > g.ApprovalExpiresAt {
		return nil, &Err{Code: ErrApprovalWindowExpired}
	}

	// The approval window itself is capped by the operator. aja chooses
	// created_at and approval_expires_at, so without these checks a replay of
	// one signed grant could stay valid for as long as aja likes.
	// Both timestamps must be positive before they are subtracted: a
	// negative created_at (e.g. math.MinInt64) would make the subtraction
	// wrap around and turn a very long window into a small one.
	if g.CreatedAt <= 0 || g.ApprovalExpiresAt <= 0 {
		return nil, &Err{Code: ErrApprovalWindowInvalid}
	}
	if g.ApprovalExpiresAt <= g.CreatedAt {
		return nil, &Err{Code: ErrApprovalWindowInvalid}
	}
	// Both timestamps are positive and the expiry is the larger one, so the
	// window below cannot overflow.
	if g.ApprovalExpiresAt-g.CreatedAt > cfg.approvalWindow() {
		return nil, &Err{Code: ErrApprovalWindowInvalid}
	}
	if g.CreatedAt > now.Unix()+MaxCreatedAtSkewSeconds {
		return nil, &Err{Code: ErrApprovalWindowInvalid}
	}

	verified := map[string]bool{}
	for i := range spec.Approvals {
		a := &spec.Approvals[i]
		approver := cfg.findApprover(a.CredentialID)
		if approver == nil {
			continue // unknown_approver: skipped
		}
		if err := passkey.Verify(approver, a, digest[:], cfg.Origin, cfg.RPID); err != nil {
			continue // recorded with its code, skipped
		}
		verified[approver.Name] = true
	}
	// The quorum is the stricter of the operator's own requirement and the one
	// the signed grant says aja enforced: aja cannot lower the operator's, and
	// the operator's cannot lower what the rule required.
	need := cfg.RequiredApprovals
	if g.ApprovalsRequired > need {
		need = g.ApprovalsRequired
	}
	if len(verified) < need {
		return nil, &Err{Code: ErrNotEnoughApprovals}
	}

	g.raw = raw
	g.digestHex = hex.EncodeToString(digest[:])
	return &g, nil
}

// approvalWindow returns the cap on approval_expires_at - created_at in
// seconds. A configuration that was never validated (or that omits the
// field) uses the default; the operator never trusts aja to widen it.
func (cfg *Config) approvalWindow() int64 {
	if cfg.MaxApprovalWindowSeconds <= 0 {
		return DefaultMaxApprovalWindowSeconds
	}
	return int64(cfg.MaxApprovalWindowSeconds)
}

func (cfg *Config) findApprover(credentialID string) *Approver {
	for i := range cfg.Approvers {
		if cfg.Approvers[i].CredentialID == credentialID {
			return &cfg.Approvers[i]
		}
	}
	return nil
}

// resourceKey renders a rule's resource in aja's config form: the
// resource, then "." + api_group when the group is not empty.
func resourceKey(r Rule) string {
	if r.APIGroup != "" {
		return r.Resource + "." + r.APIGroup
	}
	return r.Resource
}

// checkCeiling enforces that every rule is within the namespace ceiling
// (the ceiling check in Verify).
func checkCeiling(cfg *Config, g *Grant) error {
	allowed, ok := cfg.Namespaces[g.Namespace]
	if !ok {
		return &Err{Code: ErrOutsideCeiling}
	}
	if len(g.RBACRules) == 0 {
		return &Err{Code: ErrOutsideCeiling}
	}
	for _, rule := range g.RBACRules {
		if rule.Resource == "" || len(rule.Verbs) == 0 {
			return &Err{Code: ErrOutsideCeiling}
		}
		key := resourceKey(rule)
		verbs, ok := allowed[key]
		if !ok {
			return &Err{Code: ErrOutsideCeiling}
		}
		for _, v := range rule.Verbs {
			if !slices.Contains(verbs, v) {
				return &Err{Code: ErrOutsideCeiling}
			}
		}
		needsNames := false
		for _, v := range rule.Verbs {
			if v != "get" && v != "list" && v != "watch" {
				needsNames = true
			}
		}
		if needsNames && len(rule.Names) == 0 {
			return &Err{Code: ErrOutsideCeiling}
		}
		// A name must name one object: "" is not a name and "*" is not a
		// resourceName in RBAC either way, so neither may pass as a bound.
		for _, n := range rule.Names {
			if n == "" || n == "*" {
				return &Err{Code: ErrOutsideCeiling}
			}
		}
	}
	return nil
}

// strictKeys rejects grant documents that encoding/json would accept but the
// approval page (JavaScript) would not: json.Unmarshal matches keys
// case-insensitively and takes the last of duplicate keys, so a document with
// e.g. both "namespace" and "NAMESPACE" could show the human one value while
// the operator decodes another. The top level must be exactly one object
// whose keys are exactly the grant JSON names (exact case, no duplicates);
// each element of rbac_rules must be an object with exactly api_group,
// resource, verbs, names (exact case, no duplicates).
var grantKeySet = map[string]bool{
	"version": true, "id": true, "agent": true, "cluster": true,
	"api_server": true, "namespace": true, "service_account": true,
	"rbac_rules": true, "ttl_seconds": true, "reason": true,
	"created_at": true, "approval_expires_at": true,
	"policy_version": true, "rules": true, "decision": true,
	"recipient_key": true, "approvals_required": true,
}

var ruleKeySet = map[string]bool{
	"api_group": true, "resource": true, "verbs": true, "names": true,
}

func strictKeys(raw []byte) error {
	// json.Valid applies the nesting limit of encoding/json to the whole
	// document, as the old second parse did.
	if !json.Valid(raw) {
		return errors.New("grant is not valid JSON")
	}
	// Every number must fit a float64: Token parses each one as float64 and
	// fails on one out of range.
	for dec := json.NewDecoder(bytes.NewReader(raw)); ; {
		if _, err := dec.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	vals, err := strictObject(dec, grantKeySet)
	if err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after grant object")
	}
	arr, ok := vals["rbac_rules"]
	if !ok {
		return nil
	}
	dec = json.NewDecoder(bytes.NewReader(arr))
	if err := expectDelim(dec, '['); err != nil {
		return errors.New("rbac_rules must be an array")
	}
	for dec.More() {
		if _, err := strictObject(dec, ruleKeySet); err != nil {
			return fmt.Errorf("rbac_rule: %w", err)
		}
	}
	return expectDelim(dec, ']')
}

// strictObject reads one JSON object from dec whose keys are all in keys
// (exact case, no duplicates) and returns its raw values by key.
func strictObject(dec *json.Decoder, keys map[string]bool) (map[string]json.RawMessage, error) {
	if err := expectDelim(dec, '{'); err != nil {
		return nil, err
	}
	vals := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("keys must be strings")
		}
		if _, dup := vals[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		if !keys[key] {
			return nil, fmt.Errorf("unknown key %q", key)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		vals[key] = v
	}
	return vals, expectDelim(dec, '}')
}

// expectDelim consumes one token and checks it is the delimiter d.
func expectDelim(dec *json.Decoder, d json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if t, ok := tok.(json.Delim); !ok || t != d {
		return fmt.Errorf("malformed JSON: want %q, got %v", d, tok)
	}
	return nil
}
