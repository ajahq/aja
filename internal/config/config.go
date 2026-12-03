// Package config loads and validates the JSON configuration for aja-poc.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/keystore"
	"github.com/ajahq/aja/internal/policy"

	"golang.org/x/crypto/ssh"
)

// Config is the top-level configuration for the PoC server.
type Config struct {
	Listen string `json:"listen"`
	// LogFormat is the format of the server log on stderr: "json" (the
	// default) or "text".
	LogFormat string `json:"log_format,omitempty"`
	PublicURL string `json:"public_url"`
	RPID      string `json:"rp_id"`
	CAKeyFile string `json:"ca_key_file"`
	// CANextKeyFile is the key of the next SSH CA, for a rotation of a
	// configured CA (ca_key_file set): the deployer makes the file, and an
	// owner stages the rotation in Site settings. With a generated CA aja
	// makes the next key itself and this setting is refused.
	CANextKeyFile string `json:"ca_next_key_file,omitempty"`
	// CARotation sets the rules of the SSH CA rotation.
	CARotation *CARotationConfig `json:"ca_rotation,omitempty"`
	// Generated lists the keys that EnsureKeys made on this start (never in the
	// config file); the server logs and audits them.
	Generated []keystore.Generated `json:"-"`
	// defaultCA and defaultSAML say that Load filled in the default path.
	defaultCA, defaultSAML bool
	PasskeysFile           string `json:"passkeys_file"`
	AuditFile              string `json:"audit_file"`
	StateFile              string `json:"state_file"`
	// PolicyFile is the single policy file of 0.3 and earlier. In 0.4 it is
	// only read once, by the migration (default <state dir>/policy.aja);
	// the policy is then in people.aja, targets.aja and rules.aja in the
	// state directory. PolicyHistoryDir holds the history of the Rules text
	// (default <state dir>/policy-history).
	PolicyFile       string `json:"policy_file"`
	PolicyHistoryDir string `json:"policy_history_dir"`
	// SecretsDir is the directory with the secret files the Targets text
	// names (cluster CA and issuer token files). Default <state dir>/secrets.
	SecretsDir string `json:"secrets_dir,omitempty"`
	// SeedDir is an optional directory with people.aja, targets.aja and
	// rules.aja. A fresh installation, one with no texts in the state
	// directory yet, copies them from here at its first start. After that the
	// texts in the state directory are the only copy: a later change in
	// SeedDir does nothing.
	SeedDir         string `json:"seed_dir,omitempty"`
	BootstrapPerson string `json:"bootstrap_person"`
	// Agents, Hosts, Clusters, aws.accounts, policy.max_ttl_seconds,
	// policy.k8s_max_ttl_seconds and oidc.subjects are the keys that moved
	// out of the config in 0.4 (see MovedKeys). They are read only so the
	// migration can move them; once the model exists, a config that still
	// has them is refused. After the server starts, these fields of the
	// config object hold the hosts, clusters and accounts of the Targets text,
	// as the view the connectors read (and Migrated is set).
	Agents   AgentConfig      `json:"agents,omitempty"`
	Hosts    HostConfigMap    `json:"hosts,omitempty"`
	Clusters ClusterConfigMap `json:"clusters,omitempty"`
	// AWS is the optional AWS connector section (STS AssumeRoleWithSAML with a
	// generated session policy). Absent means no AWS connector.
	AWS      *awsconn.Settings `json:"aws,omitempty"`
	Policy   Policy            `json:"policy"`
	NTFY     *NTFY             `json:"ntfy,omitempty"`
	Webhooks []Webhook         `json:"webhooks,omitempty"`
	// Slack is the optional Slack app (a bot token). Without it the Slack
	// app feature is off.
	Slack *Slack `json:"slack,omitempty"`
	// OIDC is the optional OIDC sign-in block. The block is
	// absent when the installation does not use a company sign-in: the
	// feature is then off and nothing changes.
	OIDC *OIDC `json:"oidc,omitempty"`
	// RecoveryOwner is the person who is treated as an owner for this run: the recovery path
	// for an installation whose owners have all lost their passkey. It is
	// optional; empty means no recovery.
	RecoveryOwner string `json:"recovery_owner"`
	// TrustedProxies is the optional list of the proxies whose
	// X-Forwarded-For header the server may believe. Each entry is
	// a CIDR or a single IP (a bare IP means /32 or /128). The list is
	// empty by default: the server then believes no proxy at all and reads
	// the client IP from the peer address only, exactly as before.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// ProxyHops is the optional number of proxy hops in front of the
	// server (Envoy's numTrustedHops). When it is set and the peer is a
	// trusted proxy, the client IP is the ProxyHops-th entry from the right
	// of X-Forwarded-For and the header is never read further left. 0 (the
	// default) keeps the walk that skips trusted proxies.
	ProxyHops int `json:"proxy_hops,omitempty"`
	// SiteWebhookAllowedHosts lists the host names that a webhook set in
	// the web UI (Site settings) may use even when the host is plain
	// http or resolves to a private address (a Loki on the home network,
	// for example). It is only set here, in the file: the web UI cannot
	// change it. Webhooks in the "webhooks" list above are not limited by it.
	SiteWebhookAllowedHosts []string `json:"site_webhook_allowed_hosts,omitempty"`
	// Metrics is the optional /metrics endpoint (Prometheus text format). It
	// is off unless Metrics.Enabled is true.
	Metrics *Metrics `json:"metrics,omitempty"`
	// Invites holds the optional limits on the invite links people send.
	Invites InviteConfig `json:"invites,omitempty"`
	// Reports holds the optional weekly report push (the /report page needs
	// no setting).
	Reports ReportsConfig `json:"reports,omitempty"`

	// Migrated is set by the server when it moved the moved keys of this
	// config into the model in this process: the keys are then not a reason
	// to refuse the config, though the in-memory object still holds them (the
	// file was rewritten without them).
	Migrated bool `json:"-"`

	// Path is the file the config was loaded from ("" for a config built in
	// code). The migration rewrites it without the moved keys.
	Path string `json:"-"`
}

// StateDir is the directory of the state file: the people, targets and rules
// texts, the secrets directory default and the keys live under it.
func (c *Config) StateDir() string { return filepath.Dir(c.StateFile) }

// ModelFile returns the path of one of the three texts: name is "people",
// "targets" or "rules".
func (c *Config) ModelFile(name string) string {
	return filepath.Join(c.StateDir(), name+".aja")
}

// ModelHistoryDir returns the directory with the versions of one text. The
// history of the Rules text is policy_history_dir (the 0.3 history stays in
// place); the other two texts have a directory of their own next to it.
func (c *Config) ModelHistoryDir(name string) string {
	if name == "rules" {
		return c.PolicyHistoryDir
	}
	return filepath.Join(c.StateDir(), name+"-history")
}

// SecretsPath returns the secrets directory in force.
func (c *Config) SecretsPath() string {
	if c.SecretsDir != "" {
		return c.SecretsDir
	}
	return filepath.Join(c.StateDir(), "secrets")
}

// TargetsSecretsDir is the one directory the secret files of the targets live
// in: <secrets dir>/targets. It holds nothing else. The keys of aja itself (the
// SSH CA key, the SAML key, the OIDC secret, the session key, the metrics
// token) are not in it, so no name in the Targets text can reach them.
func (c *Config) TargetsSecretsDir() string {
	return filepath.Join(c.SecretsPath(), "targets")
}

// SecretFile returns the path of a secret file the Targets text names. The
// name must be a plain file name (see policy.ValidSecretName). The file is
// looked up in TargetsSecretsDir only, with Lstat: it must be a regular file,
// and the directory must not be a symbolic link. A symbolic link is refused
// unless it stays inside the targets directory after it is resolved: a
// Kubernetes projected volume (the service account token and the cluster CA of
// the Helm chart) holds each file as a link to a file in a hidden directory of
// the same volume, and this is the one use. The error never holds the
// contents.
func (c *Config) SecretFile(name string) (string, error) {
	if !policy.ValidSecretName(name) {
		return "", fmt.Errorf("%q is not a secret file name (a plain file name in the targets directory: no slash, no .., no leading dot)", name)
	}
	dir := c.TargetsSecretsDir()
	dst, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("secret file %s: the targets directory %s does not exist", name, dir)
	}
	if !dst.IsDir() {
		return "", fmt.Errorf("secret file %s: %s is not a directory (it may not be a symbolic link)", name, dir)
	}
	path := filepath.Join(dir, name)
	st, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("secret file %s: not found in %s", name, dir)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("secret file %s: the link does not resolve", name)
		}
		realDir, err := filepath.EvalSymlinks(dir)
		if err != nil || !strings.HasPrefix(real, realDir+string(filepath.Separator)) {
			return "", fmt.Errorf("secret file %s is a symbolic link that leaves the targets directory", name)
		}
		if rst, err := os.Stat(real); err != nil || !rst.Mode().IsRegular() {
			return "", fmt.Errorf("secret file %s is not a regular file", name)
		}
		return path, nil
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("secret file %s is not a regular file", name)
	}
	return path, nil
}

// Metrics configures GET /metrics. The endpoint is never public: when it is
// enabled, every control that is set must pass (the client IP is in
// AllowFrom, and the bearer token matches TokenFile), and at least one
// control must be set.
type Metrics struct {
	Enabled bool `json:"enabled"`
	// AllowFrom lists the CIDRs (or single IPs) that may scrape. The client
	// IP is read the same way as for the rate limits (trusted_proxies).
	AllowFrom []string `json:"allow_from,omitempty"`
	// TokenFile is a file with the bearer token the scraper sends. It must
	// have mode 0600 or stricter and is read on every scrape.
	TokenFile string `json:"token_file,omitempty"`
}

// validateMetrics checks the optional metrics block.
func validateMetrics(m *Metrics) error {
	if m == nil || !m.Enabled {
		return nil
	}
	if len(m.AllowFrom) == 0 && m.TokenFile == "" {
		return fmt.Errorf("metrics: set allow_from or token_file; /metrics is never public")
	}
	if _, err := ParseTrustedProxies(m.AllowFrom); err != nil {
		return fmt.Errorf("metrics.allow_from: %w", err)
	}
	if m.TokenFile != "" {
		if err := checkSecretFile("metrics.token_file", m.TokenFile); err != nil {
			return err
		}
		tok, err := readSecretFile(m.TokenFile)
		if err != nil {
			return fmt.Errorf("metrics.token_file: %w", err)
		}
		if tok == "" {
			return fmt.Errorf("metrics.token_file is empty")
		}
	}
	return nil
}

// AllowFromPrefixes returns the parsed metrics.allow_from entries.
func (m *Metrics) AllowFromPrefixes() []netip.Prefix {
	if m == nil {
		return nil
	}
	out, _ := ParseTrustedProxies(m.AllowFrom)
	return out
}

// DefaultCAMinStaged is how long a staged SSH CA rotation waits before it can
// switch, when ca_rotation.min_staged is not set: hosts need time to fetch
// the new /ca.pub.
const DefaultCAMinStaged = 24 * time.Hour

// MinCAMinStaged is the shortest ca_rotation.min_staged that Load accepts.
const MinCAMinStaged = time.Hour

// CARotationConfig is the "ca_rotation" block of the config.
type CARotationConfig struct {
	// MinStaged is the shortest time between "stage" and "switch" (a Go
	// duration such as "24h"). Not set means DefaultCAMinStaged.
	MinStaged string `json:"min_staged,omitempty"`
}

// CAMinStaged returns the minimum staged time of a CA rotation. Validate has
// checked the setting, so a bad value never gets here; it falls back to the
// default.
func (c *Config) CAMinStaged() time.Duration {
	if c.CARotation == nil || c.CARotation.MinStaged == "" {
		return DefaultCAMinStaged
	}
	d, err := time.ParseDuration(c.CARotation.MinStaged)
	if err != nil || d < MinCAMinStaged {
		return DefaultCAMinStaged
	}
	return d
}

// NextCAKeyPath is where the next SSH CA key is kept: ca_next_key_file for a
// configured CA ("" when it is not set), <state dir>/keys/ssh_ca_next for a
// generated one.
func (c *Config) NextCAKeyPath() string {
	if c.defaultCA {
		return filepath.Join(keystore.Dir(filepath.Dir(c.StateFile)), keystore.NextCAName)
	}
	return c.CANextKeyFile
}

// DefaultInviteMaxTTLHours is the longest an invite may last when
// invites.max_ttl_hours is not set (7 days).
const DefaultInviteMaxTTLHours = 168

// InviteConfig is the "invites" block of the config.
type InviteConfig struct {
	// MaxTTLHours caps the lifetime the inviter may choose, in hours. 0
	// (not set) means DefaultInviteMaxTTLHours. The choices are 1, 24, 72
	// and 168 hours; a lower cap removes the longer ones.
	MaxTTLHours int `json:"max_ttl_hours,omitempty"`
}

// DefaultReportWeeklyAt is the time of day of the weekly report push when
// reports.weekly_at is not set.
const DefaultReportWeeklyAt = "08:00"

// ReportsConfig is the "reports" block of the config.
type ReportsConfig struct {
	// WeeklyPush turns on the weekly ntfy summary to the owners (off by
	// default).
	WeeklyPush bool `json:"weekly_push,omitempty"`
	// WeeklyAt is the time of day (HH:MM, server local time) of the push on
	// Monday. Empty means DefaultReportWeeklyAt.
	WeeklyAt string `json:"weekly_at,omitempty"`
}

// ParseWeeklyAt returns the hour and minute of reports.weekly_at (the
// default when it is empty). It reports false for a value that is not HH:MM.
func (r ReportsConfig) ParseWeeklyAt() (hour, minute int, ok bool) {
	v := r.WeeklyAt
	if v == "" {
		v = DefaultReportWeeklyAt
	}
	t, err := time.Parse("15:04", v)
	if err != nil || len(v) != 5 {
		return 0, 0, false
	}
	return t.Hour(), t.Minute(), true
}

// DefaultOIDCButtonLabel is the label of the sign-in button when the OIDC
// block does not set one.
const DefaultOIDCButtonLabel = "Sign in with Okta"

// OIDC is the OIDC sign-in configuration. The provider is
// discovered from the issuer: every endpoint (authorization, token, JWKS)
// comes from the discovery document and is never typed by hand.
type OIDC struct {
	// Issuer is the provider's issuer URL. It is the only URL in the
	// block and it must be https.
	Issuer string `json:"issuer"`
	// ClientID is the application's client id at the provider.
	ClientID string `json:"client_id"`
	// ClientSecretFile is the file with the client secret. It must not be
	// readable by group or others (the same check as the other secret
	// files).
	ClientSecretFile string `json:"client_secret_file"`
	// ButtonLabel is the label of the sign-in button.
	ButtonLabel string `json:"button_label,omitempty"`
	// Subjects maps the provider's "sub" claim to an aja person name. In 0.4
	// the mapping is in the People text (sso blocks); this key is read only
	// by the migration. The link is by subject only: an email claim is not
	// proof of identity and is never used.
	Subjects map[string]string `json:"subjects,omitempty"`
}

// Webhook is one outgoing webhook destination. Audit events that
// match Events (empty = all events) are delivered asynchronously to URL in
// the given format.
type Webhook struct {
	Name       string            `json:"name"`                  // required, unique
	URL        string            `json:"url"`                   // exactly one of url / url_file
	URLFile    string            `json:"url_file"`              // exactly one of url / url_file (secret URLs never in the config)
	Format     string            `json:"format"`                // "json" | "slack" | "loki"
	Events     []string          `json:"events,omitempty"`      // empty = all events
	SecretFile string            `json:"secret_file,omitempty"` // json format: HMAC key
	TokenFile  string            `json:"token_file,omitempty"`  // optional bearer token
	Labels     map[string]string `json:"labels,omitempty"`      // loki only
	Insecure   bool              `json:"insecure,omitempty"`    // allow http://
	// ApproverAgents limits the hook to the "requested" events of the
	// requests the named agents may decide: the event is
	// delivered only when the request's approval names one of them as an
	// approver. It is empty (the default): the hook gets every event.
	// The other event types are never affected by this filter.
	ApproverAgents []string `json:"approver_agents,omitempty"`
}

// webhookLabelKeyPattern is the grammar for loki label keys.
var webhookLabelKeyPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// AgentNameRe is the pattern of an agent name (the same rule the policy
// uses for the agents of a rule or a group: ^[a-z][a-z0-9-]{0,31}$). The
// /api/agents/<name> endpoints, the enrollment and the config validation
// all use this one expression. An agent that has not enrolled yet may still
// be named in a webhook's approver_agents, so the name must be well
// formed.
var AgentNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ReservedAgentNames are valid-looking names that no agent may have: they are
// the last path segment of GET /api/agents/<name> routes that win over
// /api/agents/{name}, so an agent with such a name could not be read.
var ReservedAgentNames = map[string]bool{"labels-document": true, "decision-document": true, "pools": true}

// agentNameRe is the package-internal name of AgentNameRe.
var agentNameRe = AgentNameRe

// personNameRe is the pattern of a person name: the same rule the policy
// uses for the members of a team (^[a-z][a-z0-9-]{0,31}$). The recovery
// owner is a person name, never an agent name.
var personNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// AgentConfig is a map of agent name to agent config.
type AgentConfig map[string]Agent

// Agent holds the agent's bearer token hash. ApproverKey, when set, is an
// OpenSSH public key line; only agents with an approver_key can approve or
// deny other agents' requests. Allowed key types are the three ed25519
// forms (plain, ECDSA P-256 and security-key ed25519); every other type
// (RSA, DSA, ECDSA P-384/P-521, certificates) is a config error at startup.
type Agent struct {
	TokenSHA256 string `json:"token_sha256"`
	ApproverKey string `json:"approver_key,omitempty"`
	// Labels are the agent's labels (0.3.13): policy rules may name
	// "label:<x>" to cover every agent that carries x. They change only by
	// editing the config.
	Labels []string `json:"labels,omitempty"`
}

// LabelRe is the pattern of an agent label: the same grammar as a name.
var LabelRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// MaxAgentLabels is the most labels one agent may carry.
const MaxAgentLabels = 16

// ValidateLabels checks a label list: each label matches LabelRe, there are
// at most MaxAgentLabels, and none repeats.
func ValidateLabels(labels []string) error {
	if len(labels) > MaxAgentLabels {
		return fmt.Errorf("at most %d labels, got %d", MaxAgentLabels, len(labels))
	}
	seen := make(map[string]bool, len(labels))
	for _, l := range labels {
		if !LabelRe.MatchString(l) {
			return fmt.Errorf("%q is not a label (1-32 lowercase letters, digits or '-', starting with a letter)", l)
		}
		if seen[l] {
			return fmt.Errorf("label %q is listed twice", l)
		}
		seen[l] = true
	}
	return nil
}

// NormalizeLabels returns the labels sorted, without repeats (nil when none).
func NormalizeLabels(labels []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(labels)))
}

// approverKeyTypes is the allow-list of ssh.PublicKey types accepted as
// agents.<name>.approver_key.
var approverKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:   true, // ssh-ed25519
	ssh.KeyAlgoECDSA256:  true, // ecdsa-sha2-nistp256
	ssh.KeyAlgoSKED25519: true, // sk-ssh-ed25519@openssh.com
}

var approverKeyTypeNames = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKED25519}

// ValidateApproverKey checks one OpenSSH public key line the way the
// config's agents.<name>.approver_key is checked: the line must parse and
// its type must be one of the three allowed ed25519 forms. It is exported
// so that the agent enrollment flow validates an enrolling agent's
// approver key exactly like the config does.
func ValidateApproverKey(key string) error {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return err
	}
	if !approverKeyTypes[pub.Type()] {
		return fmt.Errorf("key type %s is not one of %s", pub.Type(), strings.Join(approverKeyTypeNames, ", "))
	}
	return nil
}

// HostConfigMap is a map of host name to host config.
type HostConfigMap map[string]Host

// Host holds the connection details for a single host.
type Host struct {
	Address  string   `json:"address"`
	HostKeys []string `json:"host_keys"`
	Logins   []string `json:"logins"`
}

// DefaultAgentInactiveDays is the number of days an agent may stay unused
// before the server suspends it by itself: 90 days. It is the
// default of policy.agent_inactive_days when the field is absent from the
// config file.
const DefaultAgentInactiveDays = 90

// Defaults of the per-agent request limits (policy.max_open_requests_per_agent,
// policy.max_requests_per_minute_per_agent and policy.request_burst_per_agent).
const (
	DefaultMaxOpenRequestsPerAgent = 20
	DefaultMaxRequestsPerMinute    = 30
	DefaultRequestBurst            = 10
)

// Policy holds the request policy limits.
type Policy struct {
	MaxTTLSeconds         int `json:"max_ttl_seconds"`
	ApprovalWindowSeconds int `json:"approval_window_seconds"`
	K8sMaxTTLSeconds      int `json:"k8s_max_ttl_seconds"`
	// AgentInactiveDays is the number of days an agent may stay unused
	// before the server suspends it by itself: the token stops
	// working, the pending requests are cancelled and the owners are
	// told. The agent is never deleted; the owner resumes it with a
	// passkey. The field is absent from the config file by default
	// (DefaultAgentInactiveDays); 0 turns the feature off. A negative
	// value is a config error.
	AgentInactiveDays int `json:"agent_inactive_days"`
	// MaxOpenRequestsPerAgent is the most requests one agent (one
	// incarnation of it; a worker counts apart from its supervisor) may hold
	// open at once: pending, or approved and still in use. Absent means
	// DefaultMaxOpenRequestsPerAgent; 0 turns the cap off; negative is a
	// config error.
	MaxOpenRequestsPerAgent int `json:"max_open_requests_per_agent"`
	// MaxRequestsPerMinutePerAgent is the rate at which one agent
	// incarnation may create requests (token bucket). Absent means
	// DefaultMaxRequestsPerMinute; 0 turns the limit off; negative is a
	// config error. RequestBurstPerAgent is the bucket size (absent means
	// DefaultRequestBurst; at least 1).
	MaxRequestsPerMinutePerAgent int `json:"max_requests_per_minute_per_agent"`
	RequestBurstPerAgent         int `json:"request_burst_per_agent"`
}

// UnmarshalJSON decodes the policy block. agent_inactive_days is read
// through a pointer, so an absent field (the default:
// DefaultAgentInactiveDays) is told apart from an explicit 0 (the feature
// off).
func (p *Policy) UnmarshalJSON(data []byte) error {
	var aux struct {
		MaxTTLSeconds         int  `json:"max_ttl_seconds"`
		ApprovalWindowSeconds int  `json:"approval_window_seconds"`
		K8sMaxTTLSeconds      int  `json:"k8s_max_ttl_seconds"`
		AgentInactiveDays     *int `json:"agent_inactive_days"`
		MaxOpen               *int `json:"max_open_requests_per_agent"`
		PerMinute             *int `json:"max_requests_per_minute_per_agent"`
		Burst                 *int `json:"request_burst_per_agent"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	p.MaxTTLSeconds = aux.MaxTTLSeconds
	p.ApprovalWindowSeconds = aux.ApprovalWindowSeconds
	p.K8sMaxTTLSeconds = aux.K8sMaxTTLSeconds
	p.AgentInactiveDays = DefaultAgentInactiveDays
	if aux.AgentInactiveDays != nil {
		p.AgentInactiveDays = *aux.AgentInactiveDays
	}
	p.MaxOpenRequestsPerAgent = DefaultMaxOpenRequestsPerAgent
	if aux.MaxOpen != nil {
		p.MaxOpenRequestsPerAgent = *aux.MaxOpen
	}
	p.MaxRequestsPerMinutePerAgent = DefaultMaxRequestsPerMinute
	if aux.PerMinute != nil {
		p.MaxRequestsPerMinutePerAgent = *aux.PerMinute
	}
	p.RequestBurstPerAgent = DefaultRequestBurst
	if aux.Burst != nil {
		p.RequestBurstPerAgent = *aux.Burst
	}
	return nil
}

// ClusterConfigMap is a map of cluster name to cluster config.
type ClusterConfigMap map[string]Cluster

// Cluster holds the connection details and allowed namespaces of one
// Kubernetes cluster.
type Cluster struct {
	APIServer         string   `json:"api_server"`
	CAFile            string   `json:"ca_file"`
	TokenFile         string   `json:"token_file"`
	IdentityNamespace string   `json:"identity_namespace"`
	Namespaces        NSConfig `json:"namespaces"`
	// Mode is "direct" (default: the PoC itself issues the TokenRequest, the
	// behaviour of today) or "operator" (an external operator issues from a
	// v3 grant the agent receives; no pre-approval or standing approvals,
	// human passkey signatures only).
	Mode string `json:"mode"`
	// Insecure is read only to refuse it: a cluster needs an https
	// api_server (ValidateCluster).
	Insecure bool `json:"insecure,omitempty"`
}

// NSConfig is a map of namespace name to the allowed resources in it.
type NSConfig map[string]NSResources

// NSResources is the allowed resources of one namespace: resource name
// ("<plural>", "<plural>.<group>", or "<plural>/<sub>") to allowed verbs.
type NSResources map[string][]string

// UnmarshalJSON decodes a Cluster from JSON. The nested namespaces map is
// decoded via an intermediate map[string]any to avoid a bug in the Go 1.26
// json decoder with doubly-nested map types in struct fields.
func (c *Cluster) UnmarshalJSON(data []byte) error {
	var aux struct {
		APIServer         string         `json:"api_server"`
		CAFile            string         `json:"ca_file"`
		TokenFile         string         `json:"token_file"`
		IdentityNamespace string         `json:"identity_namespace"`
		Namespaces        map[string]any `json:"namespaces"`
		Mode              string         `json:"mode"`
		Insecure          bool           `json:"insecure"`
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	c.APIServer = aux.APIServer
	c.CAFile = aux.CAFile
	c.TokenFile = aux.TokenFile
	c.IdentityNamespace = aux.IdentityNamespace
	c.Mode = aux.Mode
	c.Insecure = aux.Insecure
	if c.Mode == "" {
		c.Mode = "direct"
	}
	if aux.Namespaces != nil {
		c.Namespaces = make(NSConfig, len(aux.Namespaces))
		for ns, rawRes := range aux.Namespaces {
			resObj, ok := rawRes.(map[string]any)
			if !ok {
				return fmt.Errorf("clusters: namespaces[%q] must be an object", ns)
			}
			rawResources, ok := resObj["resources"].(map[string]any)
			if !ok {
				return fmt.Errorf("clusters: namespaces[%q].resources must be an object", ns)
			}
			res := make(NSResources, len(rawResources))
			for rname, rawVerbs := range rawResources {
				verbsArr, ok := rawVerbs.([]any)
				if !ok {
					return fmt.Errorf("clusters: namespaces[%q].resources[%q] must be an array of strings", ns, rname)
				}
				verbs := make([]string, 0, len(verbsArr))
				for _, v := range verbsArr {
					s, ok := v.(string)
					if !ok {
						return fmt.Errorf("clusters: namespaces[%q].resources[%q] entries must be strings", ns, rname)
					}
					verbs = append(verbs, s)
				}
				res[rname] = verbs
			}
			c.Namespaces[ns] = res
		}
	}
	return nil
}

// Slack holds the Slack app configuration (optional). The Slack API host is
// fixed to slack.com; only the file with the bot token is set here.
type Slack struct {
	// BotTokenFile is the file that holds the bot token (xoxb-...). It must
	// be a regular file with mode 0600 or stricter. aja reads it at each
	// call, so a rotated token is used without a restart.
	BotTokenFile string `json:"bot_token_file,omitempty"`
}

// SlackEnabled reports whether a Slack bot token file is configured.
func (c *Config) SlackEnabled() bool {
	return c.Slack != nil && c.Slack.BotTokenFile != ""
}

// validateSlack checks slack.bot_token_file: an absolute path to a regular
// file with mode 0600 or stricter that is not empty. The token never appears
// in an error.
func validateSlack(sl *Slack) error {
	if sl == nil || sl.BotTokenFile == "" {
		return nil
	}
	if !filepath.IsAbs(sl.BotTokenFile) {
		return fmt.Errorf("slack.bot_token_file: %q is a relative path: write an absolute path", sl.BotTokenFile)
	}
	if err := checkSecretFile("slack.bot_token_file", sl.BotTokenFile); err != nil {
		return err
	}
	tok, err := readSecretFile(sl.BotTokenFile)
	if err != nil {
		return fmt.Errorf("slack.bot_token_file: %v", err)
	}
	if tok == "" {
		return errors.New("slack.bot_token_file: the file is empty")
	}
	return nil
}

// NTFY holds the ntfy push-notification configuration (optional). Push
// notifications go to individual people only: each person sets their own
// topic on their profile page, on a server in AllowedHosts. The shared
// channel (ntfy.url, ntfy.token_file) was removed in 0.3.24.
type NTFY struct {
	// AllowedHosts are the ntfy servers a person may use for their own
	// channel (host, with the port if any).
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
}

// errNTFYSharedChannel is the load error of a config that still sets the
// removed shared ntfy channel.
const errNTFYSharedChannel = "the shared ntfy channel was removed in 0.3.24: each person sets their own topic on their profile page; remove ntfy.url and ntfy.token_file"

// legacyNTFYHint names the allowed_hosts line to add when the removed
// ntfy.url is set. Before 0.3.24 the host of ntfy.url was allowed
// automatically; now only ntfy.allowed_hosts is. Without the line, every
// personal channel is ignored. It returns "" when there is no usable url.
func legacyNTFYHint(rawURL json.RawMessage) string {
	var raw string
	if rawURL == nil || json.Unmarshal(rawURL, &raw) != nil {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return fmt.Sprintf(`. Add the host of the old ntfy.url to ntfy.allowed_hosts, or no personal channel works: "allowed_hosts": [%q]`, strings.ToLower(u.Host))
}

// UnmarshalJSON refuses the removed keys url and token_file with a clear
// message.
func (n *NTFY) UnmarshalJSON(raw []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return err
	}
	for _, k := range []string{"url", "token_file"} {
		if _, ok := keys[k]; ok {
			return errors.New(errNTFYSharedChannel + legacyNTFYHint(keys["url"]))
		}
	}
	type plain NTFY
	return json.Unmarshal(raw, (*plain)(n))
}

// NTFYAllowedHosts returns the hosts a person may use for their personal
// ntfy channel, lower-cased: the ntfy.allowed_hosts, or nil (then
// personal channels cannot be set: PUT returns 400 server_not_allowed).
func (c *Config) NTFYAllowedHosts() []string {
	if c.NTFY == nil || len(c.NTFY.AllowedHosts) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.NTFY.AllowedHosts))
	for _, h := range c.NTFY.AllowedHosts {
		out = append(out, strings.ToLower(h))
	}
	return out
}

// siteWebhookHostPattern is the grammar of an entry of
// site_webhook_allowed_hosts: a lower-case host name or an IP literal, with
// no scheme, port, path or user.
var siteWebhookHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.:-]*[a-z0-9])?$`)

// validateSiteWebhookAllowedHosts checks the site_webhook_allowed_hosts
// entries: each is a bare host (no scheme, port or path), lower case, and
// there are no duplicates.
func validateSiteWebhookAllowedHosts(hosts []string) error {
	seen := map[string]bool{}
	for i, h := range hosts {
		isIP := false
		if _, err := netip.ParseAddr(h); err == nil {
			isIP = true
		}
		if !siteWebhookHostPattern.MatchString(h) || (strings.Contains(h, ":") && !isIP) {
			return fmt.Errorf("site_webhook_allowed_hosts[%d]: %q is not a bare lower-case host name or IP (no scheme, port or path)", i, h)
		}
		if seen[h] {
			return fmt.Errorf("site_webhook_allowed_hosts[%d]: duplicate host %q", i, h)
		}
		seen[h] = true
	}
	return nil
}

// SiteWebhookHostAllowed reports whether host (a bare host name or IP, any
// case) is listed in site_webhook_allowed_hosts.
func (c *Config) SiteWebhookHostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range c.SiteWebhookAllowedHosts {
		if h == host {
			return true
		}
	}
	return false
}

// AWSSettings returns a copy of the aws section with the SAML entity id
// defaulted to public_url + "/aws/saml", or nil when there is no aws section.
func (c *Config) AWSSettings() *awsconn.Settings {
	if c.AWS == nil {
		return nil
	}
	s := *c.AWS
	if s.SAML.EntityID == "" {
		s.SAML.EntityID = strings.TrimRight(c.PublicURL, "/") + "/aws/saml"
	}
	return &s
}

// Origin returns the origin of PublicURL (scheme + host, no path).
func (c *Config) Origin() (string, error) {
	u, err := url.Parse(c.PublicURL)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host, nil
}

// ParseTrustedProxies parses the trusted_proxies entries: every
// entry is a CIDR or a single IP (a bare IP means the single address it
// names: /32 for IPv4, /128 for IPv6). The error names the entry that is
// wrong, so the operator knows which one to fix.
func ParseTrustedProxies(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		p, err := parseTrustedProxy(entry)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies[%q]: %w", entry, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// parseTrustedProxy parses one trusted_proxies entry.
func parseTrustedProxy(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return netip.Prefix{}, errors.New("the entry is empty")
	}
	if strings.Contains(entry, "/") {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			// An IPv4-mapped IPv6 prefix is the IPv4 prefix it maps
			// (the addresses of the peers are compared unmapped).
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		// The prefix is masked: a prefix with host bits set (10.1.2.3/8)
		// would match nothing at all.
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	// A bare IP is the single address it names.
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// TrustedProxyPrefixes returns the parsed trusted_proxies entries: the
// prefixes of the proxies whose X-Forwarded-For header the server may
// believe. An entry that does not parse is skipped: it is not a
// trusted proxy. The configuration is checked at startup, so this only
// happens when it was built by hand.
func (c *Config) TrustedProxyPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, entry := range c.TrustedProxies {
		p, err := parseTrustedProxy(entry)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Load reads, parses and validates the configuration from path.
// It also parses the CA private key and refuses to start if the
// file is readable by group or others.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	c.applyKeyDefaults()
	c.Path = path
	if err := c.checkExplicitKeyFiles(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// SecretsDir is where the Helm chart mounts the secret files.
const SecretsDir = "/etc/aja-secrets"

// checkExplicitKeyFiles refuses a key path that the configuration sets and
// that does not exist. A key is generated only when the setting is absent.
func (c *Config) checkExplicitKeyFiles() error {
	rel := func(p string) bool { return p != "" && !filepath.IsAbs(p) }
	if rel(c.CAKeyFile) || rel(c.CANextKeyFile) || (c.AWS != nil && (rel(c.AWS.SAML.SigningKeyFile) || rel(c.AWS.SAML.CertificateFile))) {
		return nil // Validate reports a relative path
	}
	check := func(name, p string) error {
		if p == "" {
			return nil
		}
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is set to %q and that file does not exist: make the file, or remove the setting to let aja generate a key", name, p)
		}
		return nil
	}
	if !c.defaultCA {
		if err := check("ca_key_file", c.CAKeyFile); err != nil {
			return err
		}
	}
	if err := check("ca_next_key_file", c.CANextKeyFile); err != nil {
		return err
	}
	if c.AWS != nil && !c.defaultSAML {
		if err := check("aws.saml.signing_key_file", c.AWS.SAML.SigningKeyFile); err != nil {
			return err
		}
		if err := check("aws.saml.certificate_file", c.AWS.SAML.CertificateFile); err != nil {
			return err
		}
	}
	return nil
}

// applyKeyDefaults fills in the key files that the configuration leaves out,
// and writes nothing: ca_key_file defaults to <state dir>/keys/ssh_ca, and
// with the AWS connector on and neither SAML file set, the SAML key and
// certificate default to <state dir>/keys/saml_key and saml_cert. A
// configured file is never replaced: checkExplicitKeyFiles refuses one that
// does not exist. Load is used by check commands, so it never makes a file:
// EnsureKeys does that, in the server start path.
func (c *Config) applyKeyDefaults() {
	if c.StateFile == "" {
		return // Validate reports it
	}
	dir := keystore.Dir(filepath.Dir(c.StateFile))
	if c.CAKeyFile == "" {
		c.CAKeyFile = filepath.Join(dir, "ssh_ca")
		c.defaultCA = true
	}
	if c.AWS != nil {
		sk, cf := c.AWS.SAML.SigningKeyFile, c.AWS.SAML.CertificateFile
		if sk == "" && cf == "" {
			c.AWS.SAML.SigningKeyFile = filepath.Join(dir, "saml_key")
			c.AWS.SAML.CertificateFile = filepath.Join(dir, "saml_cert")
			c.defaultSAML = true
		}
	}
}

// CAKeyFromState reports that the SSH CA key is the one in the state
// directory (generated), not a configured file.
func (c *Config) CAKeyFromState() bool { return c.defaultCA }

// SAMLKeyFromState is CAKeyFromState for the SAML key and certificate.
func (c *Config) SAMLKeyFromState() bool { return c.defaultSAML }

// EnsureKeys makes the default key files that do not exist yet (the SSH CA,
// and the SAML key and certificate with the AWS connector). The server calls
// it at start, before it reads the keys. What it made is listed in
// c.Generated for the server to log and audit.
func (c *Config) EnsureKeys(now time.Time, caPin, samlPin string) error {
	if c.defaultCA {
		g, err := keystore.EnsureSSHCA(c.CAKeyFile, caPin)
		if err != nil {
			return err
		}
		if g != nil {
			c.Generated = append(c.Generated, *g)
		}
	}
	if c.defaultSAML && c.AWS != nil {
		cn := "aja"
		if u, err := url.Parse(c.PublicURL); err == nil && u.Hostname() != "" {
			cn = u.Hostname()
		}
		g, err := keystore.EnsureSAML(c.AWS.SAML.SigningKeyFile, c.AWS.SAML.CertificateFile, cn, now, samlPin)
		if err != nil {
			return err
		}
		if g != nil {
			c.Generated = append(c.Generated, *g)
		}
	}
	return nil
}

// Validate checks all fields, including the CA key file permissions and key parsing.
func (c *Config) Validate() error {
	switch c.LogFormat {
	case "", "json", "text":
	default:
		return fmt.Errorf("log_format: must be \"json\" or \"text\", got %q", c.LogFormat)
	}
	if c.Listen == "" {
		return errors.New("listen is required")
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil {
		return fmt.Errorf("public_url: %w", err)
	}
	if u.Scheme == "" || u.Host == "" || u.Path != "" {
		return fmt.Errorf("public_url: must be scheme + host with no path, got %q", c.PublicURL)
	}
	if c.RPID == "" {
		return errors.New("rp_id is required")
	}
	if c.CAKeyFile == "" {
		return errors.New("ca_key_file is required")
	}
	if c.PasskeysFile == "" {
		return errors.New("passkeys_file is required")
	}
	if c.AuditFile == "" {
		return errors.New("audit_file is required")
	}
	if c.StateFile == "" {
		return errors.New("state_file is required")
	}
	// Every file path of the config is absolute: a relative path depends on
	// the directory the process was started in, and a server that reads or
	// writes files there is not the server the operator configured.
	if err := c.checkAbsolutePaths(); err != nil {
		return err
	}
	if c.PolicyFile == "" {
		c.PolicyFile = filepath.Join(c.StateDir(), "policy.aja")
	}
	if c.PolicyHistoryDir == "" {
		c.PolicyHistoryDir = filepath.Join(c.StateDir(), "policy-history")
	}
	if err := validateRecoveryOwner(c); err != nil {
		return err
	}
	// The trusted proxies: every entry is a CIDR or a single IP.
	if _, err := ParseTrustedProxies(c.TrustedProxies); err != nil {
		return err
	}
	if c.ProxyHops < 0 || c.ProxyHops > 8 {
		return errors.New("proxy_hops must be between 0 and 8")
	}
	if c.ProxyHops > 0 && len(c.TrustedProxies) == 0 {
		return errors.New("proxy_hops needs trusted_proxies: no proxy is trusted")
	}
	seenDigests := make(map[string]string, len(c.Agents))
	for name, a := range c.Agents {
		if !agentNameRe.MatchString(name) {
			return fmt.Errorf("agents[%s]: %q is not an agent name (1-32 lowercase letters, digits or '-', starting with a letter)", name, name)
		}
		if ReservedAgentNames[name] {
			return fmt.Errorf("agents[%s]: %q is reserved (it is the name of an API route)", name, name)
		}
		if a.TokenSHA256 != strings.ToLower(a.TokenSHA256) {
			return fmt.Errorf("agents[%s].token_sha256: must be lowercase hex", name)
		}
		raw, err := hex.DecodeString(a.TokenSHA256)
		if err != nil {
			return fmt.Errorf("agents[%s].token_sha256: %w", name, err)
		}
		if len(raw) != sha256.Size {
			return fmt.Errorf("agents[%s].token_sha256: must be the %d-byte SHA-256 digest in lowercase hex, got %d bytes", name, sha256.Size, len(raw))
		}
		if other, dup := seenDigests[a.TokenSHA256]; dup {
			return fmt.Errorf("agents[%s].token_sha256: same digest as agent %q; one bearer token must identify exactly one agent", name, other)
		}
		seenDigests[a.TokenSHA256] = name
		if a.ApproverKey != "" {
			if err := ValidateApproverKey(a.ApproverKey); err != nil {
				return fmt.Errorf("agents[%s].approver_key: %w", name, err)
			}
		}
		if err := ValidateLabels(a.Labels); err != nil {
			return fmt.Errorf("agents[%s].labels: %w", name, err)
		}
	}
	for name, h := range c.Hosts {
		if h.Address == "" {
			return fmt.Errorf("hosts[%s].address: required", name)
		}
		if len(h.HostKeys) == 0 {
			return fmt.Errorf("hosts[%s].host_keys: at least one required", name)
		}
		for _, hk := range h.HostKeys {
			if !strings.Contains(hk, " ") {
				return fmt.Errorf("hosts[%s].host_keys: invalid entry %q", name, hk)
			}
		}
		if len(h.Logins) == 0 {
			return fmt.Errorf("hosts[%s].logins: at least one required", name)
		}
	}
	if c.Policy.MaxTTLSeconds < 0 {
		return errors.New("policy.max_ttl_seconds must be positive")
	}
	if c.Policy.ApprovalWindowSeconds <= 0 {
		return errors.New("policy.approval_window_seconds must be positive")
	}
	if c.Policy.K8sMaxTTLSeconds < 0 {
		return errors.New("policy.k8s_max_ttl_seconds must be positive")
	}
	if c.Invites.MaxTTLHours < 0 {
		return fmt.Errorf("invites.max_ttl_hours must not be negative")
	}
	if c.Policy.AgentInactiveDays < 0 {
		return errors.New("policy.agent_inactive_days must not be negative")
	}
	if _, _, ok := c.Reports.ParseWeeklyAt(); !ok {
		return errors.New("reports.weekly_at must be a time of day as HH:MM, for example 08:00")
	}
	if c.Policy.MaxOpenRequestsPerAgent < 0 {
		return errors.New("policy.max_open_requests_per_agent must not be negative")
	}
	if c.Policy.MaxRequestsPerMinutePerAgent < 0 {
		return errors.New("policy.max_requests_per_minute_per_agent must not be negative")
	}
	if c.Policy.MaxRequestsPerMinutePerAgent > 0 && c.Policy.RequestBurstPerAgent < 1 {
		return errors.New("policy.request_burst_per_agent must be at least 1")
	}
	for name, cl := range c.Clusters {
		if err := ValidateCluster(name, cl); err != nil {
			return err
		}
	}
	if c.AWS != nil {
		if err := c.AWSSettings().ValidateBase(); err != nil {
			return err
		}
		if !c.defaultSAML || fileExists(c.AWS.SAML.SigningKeyFile) {
			if err := checkSecretFile("aws.saml.signing_key_file", c.AWS.SAML.SigningKeyFile); err != nil {
				return err
			}
		}
	}
	if err := validateWebhooks(c); err != nil {
		return err
	}
	if err := validateSiteWebhookAllowedHosts(c.SiteWebhookAllowedHosts); err != nil {
		return err
	}
	if err := validateSlack(c.Slack); err != nil {
		return err
	}
	if err := validateOIDC(c.OIDC); err != nil {
		return err
	}
	if err := validateMetrics(c.Metrics); err != nil {
		return err
	}
	if err := c.validateCARotation(); err != nil {
		return err
	}
	return c.validateCAKey()
}

// validateCARotation checks ca_next_key_file and ca_rotation: the next key is
// only for a configured CA, and it has the same file rules as the CA key.
func (c *Config) validateCARotation() error {
	if c.CARotation != nil && c.CARotation.MinStaged != "" {
		d, err := time.ParseDuration(c.CARotation.MinStaged)
		if err != nil || d < MinCAMinStaged {
			return fmt.Errorf("ca_rotation.min_staged: must be a duration of at least 1h such as \"24h\", got %q: hosts need time to fetch the new /ca.pub", c.CARotation.MinStaged)
		}
	}
	if c.CANextKeyFile == "" {
		return nil
	}
	if c.defaultCA {
		return errors.New("ca_next_key_file is set but ca_key_file is not: with a generated CA, aja makes the next key itself. Remove ca_next_key_file, or set ca_key_file")
	}
	if c.CANextKeyFile == c.CAKeyFile {
		return errors.New("ca_next_key_file is the same file as ca_key_file")
	}
	// The same check that staging makes: a regular file (not a link), owned by
	// the user, mode 0600 or stricter.
	if err := keystore.CheckKeyFile(c.CANextKeyFile); err != nil {
		return fmt.Errorf("ca_next_key_file: %w", err)
	}
	return checkCAKeyFile("ca_next_key_file", c.CANextKeyFile)
}

// validateOIDC checks the optional OIDC block: the issuer is an
// https URL, the client id is set, the client secret file is a secret file
// (mode 0600 or stricter), the button label has a default and every
// subject maps to a person name. A nil block is the feature being off:
// there is nothing to check.
func validateOIDC(o *OIDC) error {
	if o == nil {
		return nil
	}
	if o.Issuer == "" {
		return errors.New("oidc.issuer: required")
	}
	u, err := url.Parse(o.Issuer)
	if err != nil {
		return fmt.Errorf("oidc.issuer: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("oidc.issuer: must be an https URL, got %q", o.Issuer)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("oidc.issuer: must not carry a query or a fragment, got %q", o.Issuer)
	}
	// The issuer is kept exactly as it is written: the provider compares
	// it with the issuer of its discovery document byte for byte, so a
	// rewritten issuer (a dropped trailing slash, say) would never match
	// the provider's own. The operator writes the issuer the provider
	// advertises.
	if o.ClientID == "" {
		return errors.New("oidc.client_id: required")
	}
	if o.ClientSecretFile == "" {
		return errors.New("oidc.client_secret_file: required")
	}
	if err := checkSecretFile("oidc.client_secret_file", o.ClientSecretFile); err != nil {
		return err
	}
	if o.ButtonLabel == "" {
		o.ButtonLabel = DefaultOIDCButtonLabel
	}
	for sub, person := range o.Subjects {
		if sub == "" {
			return errors.New("oidc.subjects: the subject must not be empty")
		}
		if !personNameRe.MatchString(person) {
			return fmt.Errorf("oidc.subjects[%q]: must be a person name (1-32 lowercase letters, digits or '-', starting with a letter), got %q", sub, person)
		}
	}
	return nil
}

// validateRecoveryOwner checks the recovery owner: it is a person name, never an agent
// name, and it is optional (empty means no recovery).
func validateRecoveryOwner(c *Config) error {
	if c.RecoveryOwner == "" {
		return nil
	}
	if !personNameRe.MatchString(c.RecoveryOwner) {
		return fmt.Errorf("recovery_owner: must be a person name (1-32 lowercase letters, digits or '-', starting with a letter), got %q", c.RecoveryOwner)
	}
	return nil
}

// validateWebhooks checks the outgoing webhook configuration: names
// are non-empty and unique, exactly one of url and url_file is set, the URL
// parses and its scheme is https (or http only when Insecure), the format is
// one of the three, secret_file is required for json and must not be empty
// (an empty HMAC key signs every delivery with a key anybody can
// reproduce), and loki label keys match the label grammar. The url_file,
// secret_file and token_file files must be regular files with mode 0600 or
// stricter. Each failure is a config error at startup. The URL read from
// url_file never appears in an error (only the webhook name and the file
// path do), and neither does the secret read from secret_file (only the
// webhook name).
//
// The approver_agents of a hook name the agents whose "requested"
// events the hook wants: each name must be a configured agent or a well-formed
// agent name (an agent may enrol later), and a name may not be repeated.
func validateWebhooks(c *Config) error {
	hooks := c.Webhooks
	seen := make(map[string]bool, len(hooks))
	for i, h := range hooks {
		if h.Name == "" {
			return fmt.Errorf("webhooks[%d]: name is required", i)
		}
		if seen[h.Name] {
			return fmt.Errorf("webhooks[%d]: duplicate name %q", i, h.Name)
		}
		seen[h.Name] = true
		if h.URL != "" && h.URLFile != "" {
			return fmt.Errorf("webhooks[%s]: exactly one of url and url_file is required, both are set", h.Name)
		}
		if h.URL == "" && h.URLFile == "" {
			return fmt.Errorf("webhooks[%s]: exactly one of url and url_file is required, neither is set", h.Name)
		}
		if h.URL != "" {
			if _, err := url.Parse(h.URL); err != nil {
				return fmt.Errorf("webhooks[%s].url: %w", h.Name, err)
			}
			if !strings.HasPrefix(h.URL, "https://") && !(h.Insecure && strings.HasPrefix(h.URL, "http://")) {
				return fmt.Errorf("webhooks[%s].url: scheme must be https (or http with insecure)", h.Name)
			}
		}
		if h.URLFile != "" {
			if err := checkSecretFile("webhooks["+h.Name+"].url_file", h.URLFile); err != nil {
				return err
			}
		}
		if h.SecretFile != "" {
			if err := checkSecretFile("webhooks["+h.Name+"].secret_file", h.SecretFile); err != nil {
				return err
			}
		}
		if h.TokenFile != "" {
			if err := checkSecretFile("webhooks["+h.Name+"].token_file", h.TokenFile); err != nil {
				return err
			}
		}
		switch h.Format {
		case "json", "slack", "loki":
		default:
			return fmt.Errorf("webhooks[%s].format: must be \"json\", \"slack\" or \"loki\", got %q", h.Name, h.Format)
		}
		if h.Format == "json" {
			if h.SecretFile == "" {
				return fmt.Errorf("webhooks[%s].secret_file: required for format json", h.Name)
			}
			// The HMAC key of a json webhook must not be empty: an empty
			// key signs every delivery with a key anybody can reproduce.
			// The file is read here, at startup, and must not be empty
			// after trimming. The secret itself never appears in the
			// error, only the webhook name does.
			secret, err := readSecretFile(h.SecretFile)
			if err != nil {
				return fmt.Errorf("webhooks[%s].secret_file: %v", h.Name, err)
			}
			if secret == "" {
				return fmt.Errorf("webhooks[%s].secret_file: the secret is empty", h.Name)
			}
		}
		for k := range h.Labels {
			if !webhookLabelKeyPattern.MatchString(k) {
				return fmt.Errorf("webhooks[%s].labels: bad key %q", h.Name, k)
			}
		}
		seenAgents := map[string]bool{}
		for _, name := range h.ApproverAgents {
			if name == "" {
				return fmt.Errorf("webhooks[%s].approver_agents: the agent name must not be empty", h.Name)
			}
			if seenAgents[name] {
				return fmt.Errorf("webhooks[%s].approver_agents: duplicate agent %q", h.Name, name)
			}
			seenAgents[name] = true
			if _, ok := c.Agents[name]; ok {
				continue // a configured agent
			}
			if !agentNameRe.MatchString(name) {
				return fmt.Errorf("webhooks[%s].approver_agents: %q is not an agent name (1-32 lowercase letters, digits or '-', starting with a letter)", h.Name, name)
			}
		}
	}
	return nil
}

// checkSecretFile checks that path is a regular file with mode 0600 or
// stricter (the same check the config applies to the CA key and cluster
// token files).
func checkSecretFile(field, path string) error {
	return CheckSecretFile(field, path)
}

// readSecretFile reads the file at path and trims the whitespace around its
// contents. It is used to check that a secret is not empty; the contents
// are never part of an error.
func readSecretFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// CheckSecretFile checks that path is a regular file with mode 0600 or
// stricter. It is exported so that read sites (for example the ntfy global
// token file, which is re-read on every notification) enforce the same
// mode at the read, not only at startup.
func CheckSecretFile(field, path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s %s is not a regular file", field, path)
	}
	if st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s %s is readable by group or others (mode %o)", field, path, st.Mode().Perm())
	}
	return nil
}

// CheckCAKey checks the CA key file (mode, regular file, parses).
func (c *Config) CheckCAKey() error { return c.validateCAKey() }

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func (c *Config) validateCAKey() error {
	if c.defaultCA && !fileExists(c.CAKeyFile) {
		return nil // the server makes it at start
	}
	return checkCAKeyFile("ca_key_file", c.CAKeyFile)
}

// checkCAKeyFile checks one CA key file (mode, regular file, parses); name is
// the config key, for the message.
func checkCAKeyFile(name, path string) error {
	raw, err := keystore.ReadCAKey(name, path)
	if err != nil {
		return err
	}
	if _, err := ssh.ParsePrivateKey(raw); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// ValidateCluster checks one cluster configuration: required fields, that
// identity_namespace is not a target namespace, and that the CA and token
// files exist (the token file is not readable by group or others).
func ValidateCluster(name string, cl Cluster) error {
	if cl.Mode != "direct" && cl.Mode != "operator" {
		return fmt.Errorf("clusters[%s].mode: must be \"direct\" or \"operator\", got %q", name, cl.Mode)
	}
	if cl.APIServer == "" {
		return fmt.Errorf("clusters[%s].api_server: required", name)
	}
	apiURL, err := url.Parse(cl.APIServer)
	if err != nil {
		return fmt.Errorf("clusters[%s].api_server: %w", name, err)
	}
	if apiURL.Scheme != "https" {
		return fmt.Errorf("clusters[%s].api_server: scheme must be https, got %q (aja does not talk to a cluster in plain text)", name, apiURL.Scheme)
	}
	if cl.Insecure {
		return fmt.Errorf("clusters[%s].insecure: is not supported in 0.4: a cluster needs an https api_server and a ca_file", name)
	}
	if cl.CAFile == "" {
		return fmt.Errorf("clusters[%s].ca_file: required", name)
	}
	if cl.TokenFile == "" {
		return fmt.Errorf("clusters[%s].token_file: required", name)
	}
	if cl.IdentityNamespace == "" {
		return fmt.Errorf("clusters[%s].identity_namespace: required", name)
	}
	for ns := range cl.Namespaces {
		if ns == cl.IdentityNamespace {
			return fmt.Errorf("clusters[%s]: identity_namespace %q must not be a target namespace", name, ns)
		}
	}
	if _, err := os.Stat(cl.CAFile); err != nil {
		return fmt.Errorf("clusters[%s].ca_file: %w", name, err)
	}
	st, err := os.Stat(cl.TokenFile)
	if err != nil {
		return fmt.Errorf("clusters[%s].token_file: %w", name, err)
	}
	if st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("clusters[%s].token_file %s is readable by group or others (mode %o)", name, cl.TokenFile, st.Mode().Perm())
	}
	return nil
}

// checkAbsolutePaths refuses a relative path in any file or directory key of
// the config, naming the key. Empty paths are left to the checks of each key
// (a key with a default gets an absolute one derived from state_file).
func (c *Config) checkAbsolutePaths() error {
	paths := []struct{ key, path string }{
		{"state_file", c.StateFile},
		{"ca_key_file", c.CAKeyFile},
		{"ca_next_key_file", c.CANextKeyFile},
		{"passkeys_file", c.PasskeysFile},
		{"audit_file", c.AuditFile},
		{"policy_file", c.PolicyFile},
		{"policy_history_dir", c.PolicyHistoryDir},
		{"secrets_dir", c.SecretsDir},
		{"seed_dir", c.SeedDir},
	}
	if c.Metrics != nil {
		paths = append(paths, struct{ key, path string }{"metrics.token_file", c.Metrics.TokenFile})
	}
	if c.OIDC != nil {
		paths = append(paths, struct{ key, path string }{"oidc.client_secret_file", c.OIDC.ClientSecretFile})
	}
	if c.Slack != nil {
		paths = append(paths, struct{ key, path string }{"slack.bot_token_file", c.Slack.BotTokenFile})
	}
	if c.AWS != nil {
		paths = append(paths,
			struct{ key, path string }{"aws.saml.signing_key_file", c.AWS.SAML.SigningKeyFile},
			struct{ key, path string }{"aws.saml.certificate_file", c.AWS.SAML.CertificateFile})
	}
	for _, h := range c.Webhooks {
		paths = append(paths,
			struct{ key, path string }{"webhooks[" + h.Name + "].url_file", h.URLFile},
			struct{ key, path string }{"webhooks[" + h.Name + "].secret_file", h.SecretFile},
			struct{ key, path string }{"webhooks[" + h.Name + "].token_file", h.TokenFile})
	}
	for name, cl := range c.Clusters {
		paths = append(paths,
			struct{ key, path string }{"clusters[" + name + "].ca_file", cl.CAFile},
			struct{ key, path string }{"clusters[" + name + "].token_file", cl.TokenFile})
	}
	for _, p := range paths {
		if p.path != "" && !filepath.IsAbs(p.path) {
			return fmt.Errorf("%s: %q is a relative path: write an absolute path", p.key, p.path)
		}
	}
	return nil
}
