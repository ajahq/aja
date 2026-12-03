package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/policy"
)

// The keys that moved out of the config in 0.4. The model has one source of
// truth for each of them:
//
//	agents                       -> enrolled agents (state file)
//	hosts                        -> Targets text, ssh_host blocks
//	clusters                     -> Targets text, cluster blocks
//	aws.accounts                 -> Targets text, aws_account blocks
//	policy.max_ttl_seconds       -> Targets text, limits ssh_max_ttl
//	policy.k8s_max_ttl_seconds   -> Targets text, limits k8s_max_ttl
//	oidc.subjects                -> People text, sso blocks
//
// The migration reads them once. A config that still has one of them after
// the migration is refused, so nobody edits a key that does nothing.

// movedKeyTarget is where each moved key went, for the message.
var movedKeyTarget = map[string]string{
	"agents":                     "the enrolled agents (see the Agents page)",
	"hosts":                      "the Targets text (ssh_host blocks)",
	"clusters":                   "the Targets text (cluster blocks)",
	"aws.accounts":               "the Targets text (aws_account blocks)",
	"policy.max_ttl_seconds":     "the Targets text (limits block, ssh_max_ttl)",
	"policy.k8s_max_ttl_seconds": "the Targets text (limits block, k8s_max_ttl)",
	"oidc.subjects":              "the People text (sso blocks)",
}

// MovedKeys returns the moved keys the config still holds, sorted.
func (c *Config) MovedKeys() []string {
	if c.Migrated {
		return nil
	}
	var keys []string
	if len(c.Agents) > 0 {
		keys = append(keys, "agents")
	}
	if len(c.Hosts) > 0 {
		keys = append(keys, "hosts")
	}
	if len(c.Clusters) > 0 {
		keys = append(keys, "clusters")
	}
	if c.AWS != nil && len(c.AWS.Accounts) > 0 {
		keys = append(keys, "aws.accounts")
	}
	if c.Policy.MaxTTLSeconds != 0 {
		keys = append(keys, "policy.max_ttl_seconds")
	}
	if c.Policy.K8sMaxTTLSeconds != 0 {
		keys = append(keys, "policy.k8s_max_ttl_seconds")
	}
	if c.OIDC != nil && len(c.OIDC.Subjects) > 0 {
		keys = append(keys, "oidc.subjects")
	}
	sort.Strings(keys)
	return keys
}

// MovedFingerprints returns, for each moved key the config holds, the SHA-256
// of its value (canonical JSON). The migration records them in the state, so a
// later start can tell a leftover key that holds what was migrated (ignored,
// with a warning) from one that was edited (refused: the edit does nothing).
func (c *Config) MovedFingerprints() map[string]string {
	out := map[string]string{}
	add := func(key string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			return
		}
		sum := sha256.Sum256(raw)
		out[key] = hex.EncodeToString(sum[:])
	}
	if c.Migrated {
		return out
	}
	if len(c.Agents) > 0 {
		add("agents", c.Agents)
	}
	if len(c.Hosts) > 0 {
		add("hosts", c.Hosts)
	}
	if len(c.Clusters) > 0 {
		add("clusters", c.Clusters)
	}
	if c.AWS != nil && len(c.AWS.Accounts) > 0 {
		add("aws.accounts", c.AWS.Accounts)
	}
	if c.Policy.MaxTTLSeconds != 0 {
		add("policy.max_ttl_seconds", c.Policy.MaxTTLSeconds)
	}
	if c.Policy.K8sMaxTTLSeconds != 0 {
		add("policy.k8s_max_ttl_seconds", c.Policy.K8sMaxTTLSeconds)
	}
	if c.OIDC != nil && len(c.OIDC.Subjects) > 0 {
		add("oidc.subjects", c.OIDC.Subjects)
	}
	return out
}

// MovedKeysAgainst checks the moved keys the config still holds against the
// fingerprints the migration recorded. A key that holds what was migrated is
// returned in ignored (the caller logs a warning: remove it from the config).
// A key that was never migrated, or that differs from what was migrated, is an
// error: somebody expects an edit of it to take effect, and it does not.
func (c *Config) MovedKeysAgainst(migrated map[string]string) (ignored []string, err error) {
	have := c.MovedFingerprints()
	var bad []string
	keys := make([]string, 0, len(have))
	for k := range have {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if migrated[k] != "" && migrated[k] == have[k] {
			ignored = append(ignored, k)
			continue
		}
		reason := "was not migrated"
		if migrated[k] != "" {
			reason = "differs from what was migrated"
		}
		bad = append(bad, k+" ("+reason+"; now in "+movedKeyTarget[k]+")")
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("the config has keys that moved in 0.4: %s. aja no longer reads them, so an edit of them does nothing. Make the change where the key went, and remove the key from the config file; the old values are in the .pre-0.4 backup", strings.Join(bad, "; "))
	}
	return ignored, nil
}

// MovedKeyTarget says where a moved key went.
func MovedKeyTarget(key string) string { return movedKeyTarget[key] }

// MovedKeysError is the refusal for a config that still has moved keys after
// the model exists. It names each key and where it went.
func (c *Config) MovedKeysError() error {
	keys := c.MovedKeys()
	if len(keys) == 0 {
		return nil
	}
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+" (now in "+movedKeyTarget[k]+")")
	}
	return fmt.Errorf("the config has keys that moved in 0.4: %s. aja no longer reads them. Remove them from the config file; the old values are in the .pre-0.4 backup", strings.Join(parts, "; "))
}

// RewriteWithoutMoved writes the config file at c.Path without the moved
// keys (and with secrets_dir when it is given), after it saved the old file
// as <path>.pre-0.4. The other keys stay as they are. It does nothing when
// the file has none of the keys and secretsDir is empty.
func (c *Config) RewriteWithoutMoved(secretsDir string) error {
	if c.Path == "" {
		return errors.New("the config was not loaded from a file")
	}
	raw, err := os.ReadFile(c.Path)
	if err != nil {
		return err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	changed := false
	del := func(m map[string]json.RawMessage, key string) {
		if _, ok := m[key]; ok {
			delete(m, key)
			changed = true
		}
	}
	for _, k := range []string{"agents", "hosts", "clusters"} {
		del(top, k)
	}
	sub := func(parent, key string) {
		rawSub, ok := top[parent]
		if !ok {
			return
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(rawSub, &m); err != nil {
			return
		}
		before := len(m)
		del(m, key)
		if len(m) != before {
			b, _ := json.Marshal(m)
			top[parent] = b
		}
	}
	sub("aws", "accounts")
	sub("oidc", "subjects")
	sub("policy", "max_ttl_seconds")
	sub("policy", "k8s_max_ttl_seconds")
	if secretsDir != "" {
		b, _ := json.Marshal(secretsDir)
		top["secrets_dir"] = b
		changed = true
	}
	if !changed {
		return nil
	}
	backup := c.Path + ".pre-0.4"
	if _, err := os.Stat(backup); os.IsNotExist(err) {
		if err := os.WriteFile(backup, raw, 0600); err != nil {
			return fmt.Errorf("backup %s: %w", backup, err)
		}
	}
	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return err
	}
	mode := os.FileMode(0600)
	if st, err := os.Stat(c.Path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.Path), "."+filepath.Base(c.Path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(out, '\n')); err != nil {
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
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.Path)
}

// SecretCopy is one file of the 0.3 config that the migration copies into
// the targets directory under a plain name.
type SecretCopy struct {
	Src  string // the path the 0.3 config named
	Name string // the plain file name in the targets directory
}

// LegacyTargets converts the hosts, clusters, aws accounts and TTL limits of
// the 0.3 config into a Targets document. The secret files a cluster names
// become plain file names in the targets directory (<secrets dir>/targets):
//
//   - the in-cluster files of a 0.3 chart deployment (the pod's service
//     account token and the cluster CA) become kube-token and kube-ca.crt,
//     which the 0.4 chart projects there; they are never copied (the token
//     rotates);
//   - a file that is already in the targets directory keeps its name;
//   - any other CA file is named <cluster>-ca.crt and is returned in copies:
//     the migration copies it into the targets directory. Any other token
//     file is an error: a token is never copied.
//
// secretsDir is the secrets directory in force (the secrets_dir of the
// config, or <state dir>/secrets). It is refused when it is "/" or has fewer
// than two path parts: a directory that wide would hold other files.
func (c *Config) LegacyTargets() (doc *policy.TargetsDoc, secretsDir string, copies []SecretCopy, err error) {
	secretsDir = filepath.Clean(c.SecretsPath())
	if len(strings.Split(strings.Trim(secretsDir, string(filepath.Separator)), string(filepath.Separator))) < 2 {
		return nil, "", nil, fmt.Errorf("secrets_dir %q is too wide: set secrets_dir to a directory that holds the secrets of aja only", secretsDir)
	}
	doc = &policy.TargetsDoc{
		Hosts: []policy.SSHHostTarget{}, Clusters: []policy.K8sClusterTarget{}, Accounts: []policy.AWSAccountTarget{},
		Limits: policy.Limits{SSHMaxTTL: c.Policy.MaxTTLSeconds, K8sMaxTTL: c.Policy.K8sMaxTTLSeconds},
	}
	if doc.Limits.SSHMaxTTL <= 0 {
		doc.Limits.SSHMaxTTL = policy.DefaultSSHMaxTTL
	}
	if doc.Limits.K8sMaxTTL <= 0 {
		doc.Limits.K8sMaxTTL = policy.DefaultK8sMaxTTL
	}
	for name, h := range c.Hosts {
		doc.Hosts = append(doc.Hosts, policy.SSHHostTarget{
			Name: name, Address: h.Address,
			HostKeys: append([]string(nil), h.HostKeys...), Logins: append([]string(nil), h.Logins...),
		})
	}

	targetsDir := filepath.Join(secretsDir, "targets")
	copied := map[string]string{} // src -> name
	taken := map[string]string{}  // name -> src
	toName := func(path, cluster, kind string) (string, error) {
		if name, known := inClusterSecretName(path); known {
			return name, nil
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		if filepath.Dir(abs) == targetsDir && policy.ValidSecretName(filepath.Base(abs)) {
			return filepath.Base(abs), nil
		}
		if kind == "token" {
			// A token rotates: a copy goes stale and the cluster refuses
			// it. The token must be a file of the targets directory.
			return "", fmt.Errorf("aja does not copy a token file (it rotates, and a copy goes stale). Mount the token as a file in %s and name it there; the Helm chart does this for the pod's own token with rbac.k8sConnector.enabled", targetsDir)
		}
		if name, ok := copied[abs]; ok {
			return name, nil
		}
		name := cluster + "-" + kind
		if !policy.ValidSecretName(name) {
			sum := sha256.Sum256([]byte(cluster))
			name = "cluster-" + hex.EncodeToString(sum[:6]) + "-" + kind
		}
		if other, used := taken[name]; used && other != abs {
			return "", fmt.Errorf("two different files would get the name %s", name)
		}
		taken[name] = abs
		copied[abs] = name
		copies = append(copies, SecretCopy{Src: abs, Name: name})
		return name, nil
	}
	clusterNames := make([]string, 0, len(c.Clusters))
	for name := range c.Clusters {
		clusterNames = append(clusterNames, name)
	}
	sort.Strings(clusterNames)
	for _, name := range clusterNames {
		cl := c.Clusters[name]
		if cl.Insecure || !strings.HasPrefix(cl.APIServer, "https://") {
			return nil, "", nil, fmt.Errorf("clusters[%s]: an http api_server or insecure = true is not supported in 0.4: the cluster needs an https api_server", name)
		}
		ca, err := toName(cl.CAFile, name, "ca.crt")
		if err != nil {
			return nil, "", nil, fmt.Errorf("clusters[%s].ca_file: %w", name, err)
		}
		tok, err := toName(cl.TokenFile, name, "token")
		if err != nil {
			return nil, "", nil, fmt.Errorf("clusters[%s].token_file: %w", name, err)
		}
		t := policy.K8sClusterTarget{
			Name: name, API: cl.APIServer, Mode: cl.Mode, CAFile: ca, TokenFile: tok,
			IdentityNamespace: cl.IdentityNamespace,
		}
		if t.Mode == "" {
			t.Mode = "direct"
		}
		for ns, res := range cl.Namespaces {
			nt := policy.K8sNamespaceTarget{Name: ns, Resources: []policy.K8sResourceTarget{}}
			for r, verbs := range res {
				nt.Resources = append(nt.Resources, policy.K8sResourceTarget{Name: r, Verbs: append([]string(nil), verbs...)})
			}
			sort.Slice(nt.Resources, func(i, j int) bool { return nt.Resources[i].Name < nt.Resources[j].Name })
			t.Namespaces = append(t.Namespaces, nt)
		}
		sort.Slice(t.Namespaces, func(i, j int) bool { return t.Namespaces[i].Name < t.Namespaces[j].Name })
		doc.Clusters = append(doc.Clusters, t)
	}
	if c.AWS != nil {
		for name, a := range c.AWS.Accounts {
			at := policy.AWSAccountTarget{Name: name, ID: a.ID, SAMLProviderARN: a.SAMLProviderARN}
			for rn, r := range a.Roles {
				rt := policy.AWSRoleTarget{
					Name: rn, ARN: r.ARN,
					AllowedActions:   append([]string(nil), r.AllowedActions...),
					AllowedResources: append([]string(nil), r.AllowedResources...),
				}
				if r.MaxTTL != "" {
					d, err := time.ParseDuration(r.MaxTTL)
					if err != nil {
						return nil, "", nil, fmt.Errorf("aws.accounts[%s].roles[%s].max_ttl: %w", name, rn, err)
					}
					rt.MaxTTL = int(d / time.Second)
				}
				at.Roles = append(at.Roles, rt)
			}
			sort.Slice(at.Roles, func(i, j int) bool { return at.Roles[i].Name < at.Roles[j].Name })
			doc.Accounts = append(doc.Accounts, at)
		}
	}
	sort.Slice(doc.Hosts, func(i, j int) bool { return doc.Hosts[i].Name < doc.Hosts[j].Name })
	sort.Slice(doc.Clusters, func(i, j int) bool { return doc.Clusters[i].Name < doc.Clusters[j].Name })
	sort.Slice(doc.Accounts, func(i, j int) bool { return doc.Accounts[i].Name < doc.Accounts[j].Name })
	return doc, secretsDir, copies, nil
}

// inClusterSecretName maps the paths of the in-cluster files of a 0.3
// deployment (the cluster CA of the chart and the pod's service account) to
// the names the Helm chart of 0.4 projects them under, inside the secrets
// directory.
func inClusterSecretName(path string) (string, bool) {
	switch filepath.Clean(path) {
	case "/etc/kube-ca/ca.crt",
		"/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
		"/run/secrets/kubernetes.io/serviceaccount/ca.crt":
		return "kube-ca.crt", true
	case "/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/run/secrets/kubernetes.io/serviceaccount/token":
		return "kube-token", true
	}
	return "", false
}

// ApplyTargets fills the config's runtime view of the targets from a Targets
// document: the hosts, the clusters, the AWS accounts and the TTL limits the
// connectors read. It returns an error for a cluster whose secret files are
// missing or too open, and for AWS accounts without an aws section in the
// config (aja needs the SAML key to use them). It never reads the moved keys.
func (c *Config) ApplyTargets(d *policy.TargetsDoc) error {
	c.Hosts = make(HostConfigMap, len(d.Hosts))
	for _, h := range d.Hosts {
		c.Hosts[h.Name] = Host{Address: h.Address, HostKeys: append([]string(nil), h.HostKeys...), Logins: append([]string(nil), h.Logins...)}
	}
	c.Clusters = make(ClusterConfigMap, len(d.Clusters))
	for _, t := range d.Clusters {
		ca, err := c.SecretFile(t.CAFile)
		if err != nil {
			return fmt.Errorf("clusters[%s].ca_file: %w", t.Name, err)
		}
		tok, err := c.SecretFile(t.TokenFile)
		if err != nil {
			return fmt.Errorf("clusters[%s].token_file: %w", t.Name, err)
		}
		cl := Cluster{
			APIServer: t.API, CAFile: ca, TokenFile: tok, IdentityNamespace: t.IdentityNamespace,
			Mode: t.Mode, Namespaces: NSConfig{},
		}
		for _, ns := range t.Namespaces {
			res := NSResources{}
			for _, r := range ns.Resources {
				res[r.Name] = append([]string(nil), r.Verbs...)
			}
			cl.Namespaces[ns.Name] = res
		}
		if err := ValidateCluster(t.Name, cl); err != nil {
			return err
		}
		c.Clusters[t.Name] = cl
	}
	c.Policy.MaxTTLSeconds = d.Limits.SSHMaxTTL
	c.Policy.K8sMaxTTLSeconds = d.Limits.K8sMaxTTL
	if len(d.Accounts) > 0 {
		if c.AWS == nil {
			return errors.New("the Targets text has aws_account blocks, but the config has no aws section (aws.saml needs the SAML signing key)")
		}
		aws := *c.AWS
		aws.Accounts = make(map[string]awsconn.Account, len(d.Accounts))
		for _, a := range d.Accounts {
			acct := awsconn.Account{ID: a.ID, SAMLProviderARN: a.SAMLProviderARN, Roles: map[string]awsconn.Role{}}
			for _, r := range a.Roles {
				role := awsconn.Role{ARN: r.ARN, AllowedActions: append([]string(nil), r.AllowedActions...), AllowedResources: append([]string(nil), r.AllowedResources...)}
				if r.MaxTTL > 0 {
					role.MaxTTL = fmt.Sprintf("%ds", r.MaxTTL)
				}
				acct.Roles[r.Name] = role
			}
			aws.Accounts[a.Name] = acct
		}
		c.AWS = &aws
		if err := c.AWSSettings().ValidateStatic(); err != nil {
			return err
		}
		if err := checkSecretFile("aws.saml.signing_key_file", c.AWS.SAML.SigningKeyFile); err != nil {
			return err
		}
	} else if c.AWS != nil {
		aws := *c.AWS
		aws.Accounts = nil
		c.AWS = &aws
	}
	return nil
}

// SecretFileCheck returns the function the Targets compiler calls for every
// secret file name: the file is in the targets directory and is a regular
// file, not a symbolic link (SecretFile). (The mode of a token file is checked
// when the cluster is applied.) The error never holds the contents.
func (c *Config) SecretFileCheck() func(name string) error {
	return func(name string) error {
		_, err := c.SecretFile(name)
		return err
	}
}

// StripMoved clears the moved keys in the config object: the config the
// server runs on, whatever the file held. ApplyTargets then fills the hosts,
// clusters, accounts and limits from the Targets text, and the server marks
// the object as migrated (Migrated), so the object is not refused for the
// view it now holds.
func (c *Config) StripMoved() {
	c.Agents = nil
	c.Hosts = nil
	c.Clusters = nil
	if c.AWS != nil {
		a := *c.AWS
		a.Accounts = nil
		c.AWS = &a
	}
	if c.OIDC != nil {
		o := *c.OIDC
		o.Subjects = nil
		c.OIDC = &o
	}
	c.Policy.MaxTTLSeconds = 0
	c.Policy.K8sMaxTTLSeconds = 0
}
