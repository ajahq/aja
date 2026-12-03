// Package aws is the AWS connector: for each approved request it signs a
// SAML 2.0 assertion and makes one STS AssumeRoleWithSAML call whose session
// policy is generated from the approved scope, and returns the temporary
// credentials (docs/connectors.md).
//
// aja is a SAML identity provider for AWS and holds no AWS credentials. The
// target account has an IAM SAML provider created from aja's metadata (the
// signing certificate); STS validates the assertion against it. A session
// credential is limited to the intersection of the role's own permissions
// and the generated session policy; actions in sts, iam and organizations
// are refused before STS is called. No AWS SDK is used; the STS call is an
// unsigned Query API POST (the assertion is the credential).
//
// Integration points for other packages:
//
//   - connector.Scope.AWS (connector.AWSScope) is the typed request.
//   - Settings is the `aws` configuration section; New / connector.New with
//     connector.KindAWS build the connector.
//   - BuildSessionPolicy, ValidateAction, ValidateResource and the
//     Code* constants are usable on their own (for example by a policy
//     compiler), and Code(err) extracts a connector error code.
package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/connector"
)

func init() {
	connector.Register(connector.KindAWS, New)
}

// Connector is the AWS connector. It implements connector.Connector.
type Connector struct {
	s       Settings
	maxTTL  int
	roles   map[string]*roleInfo // "account/role"
	ceiling *ceiling
	signer  *samlSigner
	redact  *redactor
	sts     *STSClient

	// clock is the time source of Health (nil means time.Now; tests set it).
	clock func() time.Time
}

func (c *Connector) clockNow() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

type roleInfo struct {
	account, name, id string
	providerARN       string
	Role
	maxTTL int
}

// New builds the connector from connector.Config whose Settings is the JSON
// of Settings. It validates strictly, including the SAML key file mode.
func New(cfg connector.Config) (connector.Connector, error) {
	return newWithClient(cfg, nil)
}

// NewWithHTTPClient is New with a custom HTTP client for the STS call (tests
// use it to trust a fake STS server's certificate).
func NewWithHTTPClient(cfg connector.Config, hc *http.Client) (connector.Connector, error) {
	return newWithClient(cfg, hc)
}

func newWithClient(cfg connector.Config, hc *http.Client) (connector.Connector, error) {
	var s Settings
	if len(cfg.Settings) > 0 {
		if err := json.Unmarshal(cfg.Settings, &s); err != nil {
			return nil, fmt.Errorf("aws connector: settings: %w", err)
		}
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("aws connector: %w", err)
	}
	maxTTL, _ := s.maxTTLSeconds()
	cl, err := NewSTSClient(s.Region, s.Endpoint, hc)
	if err != nil {
		return nil, fmt.Errorf("aws connector: %w", err)
	}
	signer, err := LoadSAMLSigner(s.SAML.SigningKeyFile, s.SAML.CertificateFile)
	if err != nil {
		return nil, fmt.Errorf("aws connector: %w", err)
	}
	c := &Connector{
		s:      s,
		maxTTL: maxTTL,
		roles:  map[string]*roleInfo{},
		signer: signer,
		redact: &redactor{},
		sts:    cl,
	}
	cl.redact = c.redact.values
	for an, a := range s.Accounts {
		for rn, r := range a.Roles {
			ri := &roleInfo{account: an, name: rn, id: a.ID, providerARN: a.SAMLProviderARN, Role: r, maxTTL: maxTTL}
			if r.MaxTTL != "" {
				ri.maxTTL, _ = parseTTL(r.MaxTTL)
			}
			c.roles[an+"/"+rn] = ri
		}
	}
	c.ceiling = newCeiling(c.roles, maxTTL)
	return c, nil
}

// Kind is connector.KindAWS.
func (c *Connector) Kind() connector.Kind { return connector.KindAWS }

// Ceiling returns the roles' ceilings; see ceiling.go.
func (c *Connector) Ceiling() connector.Ceiling { return c.ceiling }

var identRE = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{2,64}$`)

// tagValueOK is STS's tag value alphabet, narrowed to ASCII.
var tagValueRE = regexp.MustCompile(`^[A-Za-z0-9 _.:/=+@-]{1,256}$`)

func awsScope(scope connector.Scope) (*connector.AWSScope, error) {
	if scope.Kind != connector.KindAWS || scope.AWS == nil {
		return nil, fmt.Errorf("aws connector: the scope is not an AWS scope")
	}
	return scope.AWS, nil
}

// Validate checks the scope against the role's ceiling without touching AWS:
// account and role configured, agent name usable as SourceIdentity, every
// action valid, not denied and inside the ceiling, every resource valid and
// inside the ceiling, the TTL within 900s..role max, and the generated
// session policy within 2048 bytes. Errors are *Error; see Code.
func (c *Connector) Validate(scope connector.Scope) error {
	_, _, err := c.check(scope)
	return err
}

func (c *Connector) check(scope connector.Scope) (*roleInfo, string, error) {
	a, err := awsScope(scope)
	if err != nil {
		return nil, "", err
	}
	role, ok := c.roles[a.Account+"/"+a.Role]
	if !ok {
		return nil, "", errf(CodeUnknownResource, "account or role is not configured")
	}
	// The agent name is the SourceIdentity and the aja-agent tag value, so
	// it must satisfy both alphabets (tag values do not allow ",").
	if !identRE.MatchString(a.Agent) || !tagValueRE.MatchString(a.Agent) {
		return nil, "", errf(CodeForbidden, "agent name cannot be used as an STS source identity")
	}
	// The signed account id and role ARN, when the scope carries them, must
	// be exactly what the configuration says (fail closed on drift).
	if (a.RoleARN != "" && a.RoleARN != role.ARN) || (a.AccountID != "" && a.AccountID != role.id) ||
		(a.SAMLProviderARN != "" && a.SAMLProviderARN != role.providerARN) {
		return nil, "", errf(CodeConfigChanged, "role configuration changed since approval")
	}
	if scope.TTLSeconds < MinTTLSeconds || scope.TTLSeconds > role.maxTTL {
		return nil, "", errf(CodeInvalidParams, fmt.Sprintf("ttl_seconds must be %d to %d", MinTTLSeconds, role.maxTTL))
	}
	// Deny list first, for the whole request, so a denied action is
	// reported as such even when it is also outside the ceiling.
	for _, act := range a.Actions {
		if err := ValidateAction(act); err != nil {
			return nil, "", err
		}
	}
	for _, act := range a.Actions {
		if !covered(role.AllowedActions, act, true) {
			return nil, "", errf(CodeInvalidParams, "action "+act+" is outside the role ceiling")
		}
	}
	for _, r := range a.Resources {
		if err := validateResource(r); err != nil {
			return nil, "", err
		}
		if !covered(role.AllowedResources, r, false) {
			return nil, "", errf(CodeInvalidParams, "resource "+r+" is outside the role ceiling")
		}
	}
	policy, err := BuildSessionPolicy(PolicyInput{
		Actions: a.Actions, Resources: a.Resources, Regions: a.Regions, SourceIPs: c.s.SourceIP,
	})
	if err != nil {
		return nil, "", err
	}
	return role, policy, nil
}

// SessionPolicy returns the session policy that would be sent for the scope
// (after Validate succeeds).
func (c *Connector) SessionPolicy(scope connector.Scope) (string, error) {
	_, p, err := c.check(scope)
	return p, err
}

// Prepare describes exactly what Issue will do. Offline and side-effect free.
func (c *Connector) Prepare(ctx context.Context, scope connector.Scope, now time.Time) (connector.Prepared, error) {
	role, policy, err := c.check(scope)
	if err != nil {
		return connector.Prepared{}, err
	}
	a := scope.AWS
	acts := sortedUnique(a.Actions)
	ress := sortedUnique(a.Resources)
	rows := []connector.Row{
		{Key: "Account", Value: a.Account + " (" + role.id + ")"},
		{Key: "Role", Value: role.ARN},
		{Key: "SAML provider", Value: role.providerARN},
	}
	for _, act := range acts {
		rows = append(rows, connector.Row{Key: "Action", Value: act, Write: isWrite(act)})
	}
	for _, r := range ress {
		rows = append(rows, connector.Row{Key: "Resource", Value: r})
	}
	if len(a.Regions) > 0 {
		rows = append(rows, connector.Row{Key: "Regions", Value: strings.Join(sortedUnique(a.Regions), ", ")})
	}
	if len(c.s.SourceIP) > 0 {
		rows = append(rows, connector.Row{Key: "Source IP", Value: strings.Join(sortedUnique(c.s.SourceIP), ", ")})
	}
	rows = append(rows, connector.Row{Key: "Session policy", Value: policy})
	first := acts[0]
	sentence := fmt.Sprintf("AWS: %s on %s via %s/%s", first, ress[0], a.Account, a.Role)
	if len(acts) > 1 || len(ress) > 1 {
		sentence += fmt.Sprintf(" (+%d actions, +%d resources)", len(acts)-1, len(ress)-1)
	}
	sentence += fmt.Sprintf(" for %d min", (scope.TTLSeconds+59)/60)
	return connector.Prepared{
		Description: connector.Description{Sentence: sentence, Rows: rows},
		TTLSeconds:  scope.TTLSeconds,
		PlanDigest:  connector.PlanDigest(scope),
	}, nil
}

// isWrite is a conservative heuristic for the approval screen: only Get*,
// List*, Describe*, Head* and Batch-less reads count as read.
func isWrite(action string) bool {
	_, name, _ := strings.Cut(action, ":")
	for _, p := range []string{"Get", "List", "Describe", "Head"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// leaseData is the connector data stored with a lease.
type leaseData struct {
	Account     string `json:"account"`
	Role        string `json:"role"`
	RoleARN     string `json:"role_arn"`
	SessionName string `json:"session_name"`
	AccessKeyID string `json:"access_key_id"`
}

// tagSafe maps every byte outside the STS tag-value alphabet to "-".
func tagSafe(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r < 0x80 && strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _.:/=+@-", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() > 256 {
		return b.String()[:256]
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

func sessionName(id string) string {
	var b strings.Builder
	for _, r := range id {
		if r < 0x80 && strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+=,.@-", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := b.String()
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// Issue signs a SAML assertion and calls STS AssumeRoleWithSAML for exactly
// the scope Prepare described. The session name is the lease id,
// SourceIdentity the agent name, and the principal tags (session tags) are
// aja-request, aja-agent and (when known) aja-approver.
// Issued.Secret is JSON {"secret_access_key","session_token"}; sealing to the
// agent's key is the server's job.
func (c *Connector) Issue(ctx context.Context, scope connector.Scope, p connector.Prepared, d connector.Delivery, lease connector.Lease, now time.Time) (connector.Issued, error) {
	if connector.PlanDigest(scope) != p.PlanDigest {
		return connector.Issued{}, errf(CodePlanMismatch, "")
	}
	_, policy, err := c.check(scope)
	if err != nil {
		return connector.Issued{}, err
	}
	a := scope.AWS
	// Issue assumes exactly the ARNs the person signed: a scope without
	// them is refused, and check() has verified they equal the configured
	// ones.
	if a.RoleARN == "" || a.AccountID == "" || a.SAMLProviderARN == "" {
		return connector.Issued{}, errf(CodeConfigChanged, "scope carries no signed role ARN or SAML provider ARN")
	}
	// A certificate that has expired (the server keeps running) cannot sign.
	if err := c.signer.validAt(now); err != nil {
		return connector.Issued{}, errf(CodeSTS, err.Error())
	}
	name := sessionName(lease.ID)
	if !identRE.MatchString(name) {
		return connector.Issued{}, errf(CodeForbidden, "lease id cannot be used as an STS session name")
	}
	tags := []Tag{{"aja-request", name}, {"aja-agent", a.Agent}}
	if a.Approver != "" {
		v := a.Approver
		if !tagValueRE.MatchString(v) {
			v = tagSafe(v)
		}
		tags = append(tags, Tag{"aja-approver", v})
	}
	assertion, err := c.signer.assertionB64(samlInput{
		Issuer: c.s.SAML.EntityID, NameID: a.Agent, RoleARN: a.RoleARN, ProviderARN: a.SAMLProviderARN,
		SessionName: name, SessionIndex: lease.ID, SourceIdentity: a.Agent,
		Duration: scope.TTLSeconds, Tags: tags, Now: now,
	})
	if err != nil {
		return connector.Issued{}, errf(CodeSTS, err.Error())
	}
	out, err := c.sts.AssumeRoleWithSAML(ctx, AssumeRoleWithSAMLInput{
		RoleARN: a.RoleARN, PrincipalARN: a.SAMLProviderARN, Assertion: assertion,
		Policy: policy, DurationSeconds: scope.TTLSeconds,
	})
	if err != nil {
		return connector.Issued{}, err
	}
	secret, _ := json.Marshal(map[string]string{
		"secret_access_key": out.Credentials.SecretAccessKey,
		"session_token":     out.Credentials.SessionToken,
	})
	data, _ := json.Marshal(leaseData{
		Account: a.Account, Role: a.Role, RoleARN: a.RoleARN, SessionName: name,
		AccessKeyID: out.Credentials.AccessKeyID,
	})
	// Remember the session secrets for redaction.
	c.redact.addIssued(now, out.Credentials.Expiration, out.Credentials.SecretAccessKey, out.Credentials.SessionToken)
	return connector.Issued{
		Public: map[string]string{
			"access_key_id":    out.Credentials.AccessKeyID,
			"assumed_role_arn": out.AssumedRoleARN,
			"expiration":       out.Credentials.Expiration.Format(time.RFC3339),
			"region":           c.s.Region,
		},
		Secret:        secret,
		NotAfter:      out.Credentials.Expiration,
		ConnectorData: data,
	}, nil
}

// Revoke: STS sessions cannot be revoked by aja, they end by expiry.
func (c *Connector) Revoke(ctx context.Context, lease connector.Lease) error {
	return connector.ErrNotRevocable
}

// Cleanup: Issue creates nothing at the target.
func (c *Connector) Cleanup(ctx context.Context, lease connector.Lease) error { return nil }

// Health reports the SAML mode, the entity id and the signing certificate's
// expiry. It makes no STS call: aja has no credentials to test. It is not OK
// once the certificate has expired, and warns within 30 days of expiry.
func (c *Connector) Health(ctx context.Context) connector.Health {
	h := connector.Health{CheckedAt: time.Now()}
	exp, ok := describeCertExpiry(c.signer.cert, c.clockNow())
	h.OK = ok
	h.Detail = "SAML federation (sts:AssumeRoleWithSAML); entity id " + c.s.SAML.EntityID + "; " + exp
	return h
}

// AuditFields returns the non-secret audit fields of a lease.
func (c *Connector) AuditFields(lease connector.Lease) map[string]string {
	f := map[string]string{}
	a := lease.Scope.AWS
	if a == nil {
		return f
	}
	f["account"] = a.Account
	f["role"] = a.Role
	f["actions"] = strings.Join(sortedUnique(a.Actions), ",")
	f["resources"] = strings.Join(sortedUnique(a.Resources), ",")
	if len(a.Regions) > 0 {
		f["regions"] = strings.Join(sortedUnique(a.Regions), ",")
	}
	var d leaseData
	if len(lease.ConnectorData) > 0 && json.Unmarshal(lease.ConnectorData, &d) == nil {
		f["role_arn"] = d.RoleARN
		f["session_name"] = d.SessionName
		f["access_key_id"] = d.AccessKeyID
	}
	return f
}

// SecretValues returns the session secrets issued so far, for redaction.
func (c *Connector) SecretValues() []string { return c.redact.values() }
