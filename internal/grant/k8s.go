// K8s grant document, ID generation and request validation.

package grant

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// K8sVersion is the K8s grant format version.
const K8sVersion = "aja-poc/k8s/2"

// K8sGrantVersion3 is the operator-mode K8s grant format version:
// the same document as K8sVersion plus the recipient_key field last.
const K8sGrantVersion3 = "aja/k8s-grant/3"

// K8sGrantVersion4 is the operator-mode K8s grant format version since 0.4.4:
// the v3 document plus the approvals_required field last. The operator
// accepts only this version.
const K8sGrantVersion4 = "aja/k8s-grant/4"

// K8sMaxApprovalsRequired is the largest approvals_required the operator accepts.
const K8sMaxApprovalsRequired = 16

// K8sMinTTLSeconds is the minimum allowed K8s TTL (the TokenRequest minimum).
const K8sMinTTLSeconds = 600

// K8sGrant is the exact document that is marshalled once and whose
// SHA-256 digest is used as the WebAuthn challenge. Field order is part of
// the format, with the policy fields last.
type K8sGrant struct {
	Version        string    `json:"version"`
	ID             string    `json:"id"`
	Agent          string    `json:"agent"`
	Cluster        string    `json:"cluster"`
	APIServer      string    `json:"api_server"`
	Namespace      string    `json:"namespace"`
	ServiceAccount string    `json:"service_account"` // "<identity_namespace>/aja-<id without req_>"
	Rules          []K8sRule `json:"rbac_rules"`      // as validated, verbs and names sorted
	TTL            int       `json:"ttl_seconds"`
	Reason         string    `json:"reason"`
	Created        int64     `json:"created_at"`
	Expires        int64     `json:"approval_expires_at"`
	PolicyVersion  int       `json:"policy_version"` // policy version evaluated at submission
	PolicyRules    []string  `json:"rules"`          // the requirement rule names, in file order
	// Decision is "approve" (the default, a human approval), "allow" (an
	// allow rule pre-approved it) or "standing" (a
	// standing approval auto-approved it). AllowRule is
	// the name of the allow rule that pre-approved the request (allow only);
	// StandingID is the standing approval that did it (standing only).
	Decision   string  `json:"decision,omitempty"`
	AllowRule  *string `json:"allow_rule,omitempty"`
	StandingID *string `json:"standing_id,omitempty"`
}

// K8sRule is one validated RBAC rule.
type K8sRule struct {
	APIGroup string   `json:"api_group"` // "" for core
	Resource string   `json:"resource"`  // plural, or plural/sub
	Verbs    []string `json:"verbs"`
	Names    []string `json:"names"` // [] means all names (reads only)
}

// K8s error codes for request validation, in the order Validate checks them.
const (
	K8sErrUnknownCluster      = "unknown_cluster"
	K8sErrNamespaceNotAllowed = "namespace_not_allowed"
	K8sErrResourceNotAllowed  = "resource_not_allowed"
	K8sErrVerbNotAllowed      = "verb_not_allowed"
	K8sErrBadNames            = "bad_names"
	K8sErrNamesRequired       = "names_required"
	K8sErrBadTTL              = "bad_ttl"
	// K8sErrBadRequest is a request with "*" in a resource or a verb: no
	// target or rule has such an entry, and a deny rule would not see it.
	K8sErrBadRequest = "bad_request"
)

// dns1123Name is the DNS-1123 label-like pattern a Kubernetes namespace or
// service account name must match.
var dns1123Name = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// K8sRuleRequest is one untrusted rule from the request body.
type K8sRuleRequest struct {
	Resource string
	Verbs    []string
	Names    []string
}

// K8sRequest holds the untrusted K8s request fields validated by
// K8sValidator.Validate. The bearer token is checked by the server.
type K8sRequest struct {
	Cluster   string
	Namespace string
	Rules     []K8sRuleRequest
	TTL       int
	TTLSet    bool
	Reason    string
}

// K8sClusterInfo holds the cluster configuration needed for validation.
type K8sClusterInfo struct {
	APIServer string
	// Namespaces maps namespace name to allowed resources, which maps a
	// resource (plural, or plural/sub, optionally group-qualified as
	// plural.group) to the allowed verbs.
	Namespaces map[string]map[string][]string
}

// K8sOptions configures a K8sValidator.
type K8sOptions struct {
	Clusters      map[string]K8sClusterInfo
	MaxTTLSeconds int
}

// K8sValidator validates K8s requests.
type K8sValidator struct {
	Clusters      map[string]K8sClusterInfo
	MaxTTLSeconds int
}

// NewK8sValidator builds a K8sValidator from Options.
func NewK8sValidator(o K8sOptions) *K8sValidator {
	return &K8sValidator{Clusters: o.Clusters, MaxTTLSeconds: o.MaxTTLSeconds}
}

// verbsAllowed reports whether every verb in verbs is in allowed.
func verbsAllowed(allowed, verbs []string) bool {
	for _, verb := range verbs {
		if !slices.Contains(allowed, verb) {
			return false
		}
	}
	return true
}

// namesDNS1123 reports whether every name matches the DNS-1123 pattern.
func namesDNS1123(names []string) bool {
	for _, n := range names {
		if !dns1123Name.MatchString(n) {
			return false
		}
	}
	return true
}

// Validate runs the request checks in order (cluster, namespace, rules, TTL);
// the first failure wins. The bearer token is checked by the server.
func (v *K8sValidator) Validate(r *K8sRequest) error {
	// "*" is not a verb and not a resource. A deny rule compares
	// text, so a requested "*" would slip past "delete".
	for _, rule := range r.Rules {
		if strings.Contains(rule.Resource, "*") {
			return &Err{Code: K8sErrBadRequest}
		}
		for _, v := range rule.Verbs {
			if strings.Contains(v, "*") {
				return &Err{Code: K8sErrBadRequest}
			}
		}
	}
	// 1. cluster is configured, then the namespace is configured for it.
	cluster, ok := v.Clusters[r.Cluster]
	if !ok {
		return &Err{Code: K8sErrUnknownCluster}
	}
	resources, ok := cluster.Namespaces[r.Namespace]
	if !ok {
		return &Err{Code: K8sErrNamespaceNotAllowed}
	}

	// 2. rules: 1–5 entries.
	if len(r.Rules) < 1 || len(r.Rules) > 5 {
		return &Err{Code: K8sErrResourceNotAllowed}
	}
	for _, rule := range r.Rules {
		allowed, ok := resources[rule.Resource]
		if !ok {
			return &Err{Code: K8sErrResourceNotAllowed}
		}
		if len(rule.Verbs) < 1 || len(rule.Verbs) > 5 || !distinctSet(rule.Verbs) || !verbsAllowed(allowed, rule.Verbs) {
			return &Err{Code: K8sErrVerbNotAllowed}
		}
		if len(rule.Names) > 5 || !distinctSet(rule.Names) || !namesDNS1123(rule.Names) {
			return &Err{Code: K8sErrBadNames}
		}
		// Any rule containing a verb other than get/list/watch must have
		// at least one name (no unnamed writes, never deletecollection).
		if len(rule.Names) == 0 && !verbsAllowed([]string{"get", "list", "watch"}, rule.Verbs) {
			return &Err{Code: K8sErrNamesRequired}
		}
	}

	// 3. ttl_seconds is an integer, 600 <= ttl <= k8s_max_ttl_seconds.
	if !r.TTLSet {
		return &Err{Code: K8sErrBadTTL}
	}
	if r.TTL < K8sMinTTLSeconds || r.TTL > v.MaxTTLSeconds {
		return &Err{Code: K8sErrBadTTL}
	}

	// 4. reason as for SSH: 1–500 bytes, every byte 0x20–0x7E.
	if !validPrintable(r.Reason, 500) {
		return &Err{Code: ErrBadReason}
	}

	return nil
}

// NormalizedRules returns the rules as stored in the grant: verbs and names
// sorted, empty names represented by an empty slice (JSON []).
func NormalizedRules(rules []K8sRuleRequest) []K8sRule {
	return normalizedRules(rules)
}

// normalizedRules returns the rules as stored in the grant: verbs and names
// sorted, empty names represented by an empty slice (JSON []).
func normalizedRules(rules []K8sRuleRequest) []K8sRule {
	out := make([]K8sRule, 0, len(rules))
	for _, r := range rules {
		resource, group := splitResource(r.Resource)
		verbs := append([]string(nil), r.Verbs...)
		sort.Strings(verbs)
		names := make([]string, 0, len(r.Names))
		if len(r.Names) > 0 {
			names = append(names, r.Names...)
			sort.Strings(names)
		}
		out = append(out, K8sRule{
			APIGroup: group,
			Resource: resource,
			Verbs:    verbs,
			Names:    names,
		})
	}
	return out
}

// splitResource splits "pods", "pods/log" or "deployments.apps" into the
// plain resource and the API group. The group is "" for core resources.
// The format is "<plural>.<group>" (e.g. "deployments.apps" → resource
// "deployments", group "apps"), or "<plural>" / "<plural>/<sub>" for core.
func splitResource(raw string) (resource, group string) {
	// Strip subresource (everything after '/').
	core := raw
	if i := indexByte(raw, '/'); i >= 0 {
		core = raw[:i]
	}
	// Split on '.' for the group.
	if i := indexByte(core, '.'); i >= 0 {
		return core[:i], core[i+1:]
	}
	return raw, ""
}

// V2Bytes re-marshals the grant to its v2 bytes (the exact document NewK8s
// produced; the server stores these bytes and never re-marshals them).
func (g *K8sGrant) V2Bytes() ([]byte, error) {
	b, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// k8sGrantFieldOrder is the v2 field order of K8sGrant, excluding "version"
// (the first field) which every variant sets itself. It is also the v3
// order: the v3 document has every v2 field in this same order.
var k8sGrantFieldOrder = []string{
	"id", "agent", "cluster", "api_server", "namespace", "service_account",
	"rbac_rules", "ttl_seconds", "reason", "created_at",
	"approval_expires_at", "policy_version", "rules",
	"decision", "allow_rule", "standing_id",
}

// K8sGrantV3 returns the v3 grant document bytes for g (operator-mode
// clusters) with the given recipient key, plus the SHA-256 digest of
// those bytes. The v3 document has every field of the v2 document in the
// same order, with version "aja/k8s-grant/3" and recipient_key last. The
// optional decision/allow_rule/standing_id fields are omitted exactly as in
// v2 (on operator-mode clusters they are never set).
func K8sGrantV3(g K8sGrant, recipientKey string) ([]byte, []byte, error) {
	return k8sGrantOperator(g, K8sGrantVersion3, recipientKey, 0)
}

// K8sGrantV4 returns the v4 grant document bytes for g (operator-mode
// clusters) and the SHA-256 digest of those bytes: the v3 document with
// version "aja/k8s-grant/4" and approvals_required last (after
// recipient_key). approvalsRequired is the number of distinct approvers the
// matching rule required; it is part of the signed bytes, so the operator
// can enforce the same quorum aja did. It must be 1..16.
func K8sGrantV4(g K8sGrant, recipientKey string, approvalsRequired int) ([]byte, []byte, error) {
	if approvalsRequired < 1 || approvalsRequired > K8sMaxApprovalsRequired {
		return nil, nil, fmt.Errorf("approvals_required %d out of range 1..%d", approvalsRequired, K8sMaxApprovalsRequired)
	}
	return k8sGrantOperator(g, K8sGrantVersion4, recipientKey, approvalsRequired)
}

// k8sGrantOperator builds the v3 (approvalsRequired 0) or v4 document.
func k8sGrantOperator(g K8sGrant, version, recipientKey string, approvalsRequired int) ([]byte, []byte, error) {
	v2, err := g.V2Bytes()
	if err != nil {
		return nil, nil, err
	}
	// Decode the v2 document to find which optional fields are present
	// (round-tripping through map[string]any is lossless here: every value
	// is a string, number or array).
	var doc map[string]any
	if err := json.Unmarshal(v2, &doc); err != nil {
		return nil, nil, err
	}
	// Re-encode in the fixed field order: version first (the v3 string),
	// then the v2 fields in the same order they appear in the v2 document,
	// then recipient_key last.
	type field struct {
		key   string
		value any
	}
	fields := []field{{"version", version}}
	for _, k := range k8sGrantFieldOrder {
		if v, ok := doc[k]; ok {
			fields = append(fields, field{k, v})
		}
	}
	fields = append(fields, field{"recipient_key", recipientKey})
	if version == K8sGrantVersion4 {
		fields = append(fields, field{"approvals_required", approvalsRequired})
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, _ := json.Marshal(f.key)
		buf.Write(kb)
		buf.WriteByte(':')
		vb, err := json.Marshal(f.value)
		if err != nil {
			return nil, nil, err
		}
		buf.Write(vb)
	}
	buf.WriteByte('}')
	b := buf.Bytes()
	d := sha256.Sum256(b)
	return b, d[:], nil
}

// NewK8s creates a new K8s grant with a fresh random ID. It returns the
// grant, its marshalled bytes (json.Marshal, never re-marshalled) and the
// SHA-256 digest of those bytes. identityNamespace is where the
// ServiceAccount is created; rules must already be validated.
func NewK8s(agent, cluster, apiServer, identityNamespace, namespace string, rules []K8sRule, ttl int, reason string, created int64, approvalWindowSeconds int, policyVersion int, ruleNames []string) (K8sGrant, []byte, []byte, error) {
	id := NewID("req_")
	g := K8sGrant{
		Version:        K8sVersion,
		ID:             id,
		Agent:          agent,
		Cluster:        cluster,
		APIServer:      apiServer,
		Namespace:      namespace,
		ServiceAccount: identityNamespace + "/aja-" + id[len("req_"):],
		Rules:          rules,
		TTL:            ttl,
		Reason:         reason,
		Created:        created,
		Expires:        created + int64(approvalWindowSeconds),
		PolicyVersion:  policyVersion,
		PolicyRules:    ruleNames,
		Decision:       "approve", // the server overrides it to "allow"/"standing"
	}
	if g.PolicyRules == nil {
		g.PolicyRules = []string{}
	}
	b, err := json.Marshal(g)
	if err != nil {
		return K8sGrant{}, nil, nil, err
	}
	d := sha256.Sum256(b)
	return g, b, d[:], nil
}

// SetAllow marks the K8s grant as pre-approved by an allow rule and returns
// the re-marshalled bytes.
func (g *K8sGrant) SetAllow(rule string) []byte {
	g.Decision = "allow"
	r := rule
	g.AllowRule = &r
	b, _ := json.Marshal(g)
	return b
}

// SetStanding marks the K8s grant as auto-approved by a standing approval
// and returns the re-marshalled bytes.
func (g *K8sGrant) SetStanding(standingID string) []byte {
	g.Decision = "standing"
	s := standingID
	g.StandingID = &s
	b, _ := json.Marshal(g)
	return b
}

// K8sObjectName returns "aja-<id without the req_ prefix>", the object name
// used for the ServiceAccount, Role and RoleBinding.
func K8sObjectName(id string) string {
	return "aja-" + id[len("req_"):]
}

// indexByte returns the index of the first occurrence of c in s, or -1.
func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func distinctSet(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
