package policy

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// The Targets text: what aja may reach. ssh hosts, Kubernetes clusters, AWS
// accounts with their roles, and the connector TTL limits. A secret is
// never in the text: a target names a secret file by name, and the file is
// under the secrets directory of the server. The text has no syntax to name
// a person, a team or a rule.

// Default connector TTL limits, in seconds (the 0.3 defaults).
const (
	DefaultSSHMaxTTL = 3600
	DefaultK8sMaxTTL = 3600
)

// SSHHostTarget is one ssh host aja may reach.
type SSHHostTarget struct {
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	HostKeys []string `json:"host_keys"`
	Logins   []string `json:"logins"`
}

// K8sResourceTarget is one resource of a namespace and its allowed verbs.
type K8sResourceTarget struct {
	Name  string   `json:"name"`
	Verbs []string `json:"verbs"`
}

// K8sNamespaceTarget is one namespace of a cluster.
type K8sNamespaceTarget struct {
	Name      string              `json:"name"`
	Resources []K8sResourceTarget `json:"resources"`
}

// K8sClusterTarget is one Kubernetes cluster. CAFile and TokenFile are file
// names under the secrets directory (never paths, never the secret).
type K8sClusterTarget struct {
	Name              string               `json:"name"`
	API               string               `json:"api"`
	Mode              string               `json:"mode"` // "direct" or "operator"
	CAFile            string               `json:"ca_file"`
	TokenFile         string               `json:"token_file"`
	IdentityNamespace string               `json:"identity_namespace"`
	Namespaces        []K8sNamespaceTarget `json:"namespaces"`
}

// AWSRoleTarget is one pre-created AWS role and its ceiling. MaxTTL is in
// seconds, 0 for the connector limit.
type AWSRoleTarget struct {
	Name             string   `json:"name"`
	ARN              string   `json:"arn"`
	MaxTTL           int      `json:"max_ttl,omitempty"`
	AllowedActions   []string `json:"allowed_actions"`
	AllowedResources []string `json:"allowed_resources"`
}

// AWSAccountTarget is one AWS account and its roles.
type AWSAccountTarget struct {
	Name            string          `json:"name"`
	ID              string          `json:"id"`
	SAMLProviderARN string          `json:"saml_provider_arn"`
	Roles           []AWSRoleTarget `json:"roles"`
}

// Limits are the connector TTL limits in seconds. 0 in the text means the
// default; the compiled document always holds the value in force.
type Limits struct {
	SSHMaxTTL int `json:"ssh_max_ttl"`
	K8sMaxTTL int `json:"k8s_max_ttl"`
}

// TargetsDoc is the compiled Targets text. The lists are sorted by name.
type TargetsDoc struct {
	Hosts    []SSHHostTarget    `json:"ssh_hosts"`
	Clusters []K8sClusterTarget `json:"clusters"`
	Accounts []AWSAccountTarget `json:"aws_accounts"`
	Limits   Limits             `json:"limits"`
}

// TargetsOptions are the facts about the server a Targets text cannot state.
type TargetsOptions struct {
	// AWSMaxTTL is the AWS connector limit in seconds, the ceiling of a role
	// that sets none (0: the 1 h default).
	AWSMaxTTL int
	// CheckSecretFile, when set, checks one secret file name (it exists under
	// the secrets directory and has a safe mode). Its error text goes into
	// the compile error. Nil skips the check (a pure compile).
	CheckSecretFile func(name string) error
	// hard collects the hardening refusals (see harden.go); nil is strict.
	hard *hardSink
}

var (
	targetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	awsNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	awsAcctRe    = regexp.MustCompile(`^[0-9]{12}$`)
	awsRoleRe    = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=.@_/-]{1,512}$`)
	awsProvRe    = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):saml-provider/[A-Za-z0-9+=.@_-]{1,128}$`)
)

// secretNameRe is a secret file name: a plain file name, with no directory
// part. A name never starts with a dot or a dash and never holds a slash.
var secretNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ValidSecretName reports whether s is a secret file name: a plain file name
// of the dedicated targets directory (<secrets dir>/targets/). It has no
// slash, no "..", no leading dot, and at most 64 characters. It is a name,
// never a path, so it cannot reach another file of the secrets directory (the
// keys of aja itself) or any file outside it.
func ValidSecretName(s string) bool {
	return secretNameRe.MatchString(s) && !strings.Contains(s, "..")
}

// CompileTargets compiles a parsed Targets text.
func CompileTargets(f *File, o TargetsOptions) (*TargetsDoc, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	doc := &TargetsDoc{
		Hosts: []SSHHostTarget{}, Clusters: []K8sClusterTarget{}, Accounts: []AWSAccountTarget{},
		Limits: Limits{SSHMaxTTL: DefaultSSHMaxTTL, K8sMaxTTL: DefaultK8sMaxTTL},
	}
	for _, a := range f.Attrs {
		add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
	}
	awsMax := o.AWSMaxTTL
	if awsMax <= 0 {
		awsMax = 3600
	}
	seen := map[string]bool{}
	var limitsSeen bool
	for i := range f.Blocks {
		b := f.Blocks[i]
		switch b.Name {
		case "ssh_host":
			if seen["ssh_host/"+b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate ssh_host \""+b.Label+"\"")
				continue
			}
			seen["ssh_host/"+b.Label] = true
			if h, hErrs := compileSSHHost(b, o.hard); len(hErrs) == 0 {
				doc.Hosts = append(doc.Hosts, *h)
			} else {
				errs = append(errs, hErrs...)
			}
		case "cluster":
			if seen["cluster/"+b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate cluster \""+b.Label+"\"")
				continue
			}
			seen["cluster/"+b.Label] = true
			if c, cErrs := compileClusterTarget(b, o); len(cErrs) == 0 {
				doc.Clusters = append(doc.Clusters, *c)
			} else {
				errs = append(errs, cErrs...)
			}
		case "aws_account":
			if seen["aws_account/"+b.Label] {
				add(b.LabelLine, b.LabelCol, "duplicate_name", "duplicate aws_account \""+b.Label+"\"")
				continue
			}
			seen["aws_account/"+b.Label] = true
			if a, aErrs := compileAWSAccount(b, awsMax); len(aErrs) == 0 {
				doc.Accounts = append(doc.Accounts, *a)
			} else {
				errs = append(errs, aErrs...)
			}
		case "limits":
			if limitsSeen {
				add(b.IdentLine, b.IdentCol, "duplicate", "at most one limits block")
				continue
			}
			limitsSeen = true
			l, lErrs := compileLimits(b)
			errs = append(errs, lErrs...)
			if len(lErrs) == 0 {
				doc.Limits = *l
			}
		default:
			add(b.IdentLine, b.IdentCol, "unknown_item", "unknown top-level block "+b.Name+" (the Targets text has ssh_host, cluster, aws_account and limits)")
		}
	}
	// A secret file is checked where it is named, when the server asks for it.
	if o.CheckSecretFile != nil {
		for i := range f.Blocks {
			b := &f.Blocks[i]
			if b.Name != "cluster" {
				continue
			}
			for _, a := range b.Attrs {
				if a.Name != "ca_file" && a.Name != "token_file" {
					continue
				}
				if a.Val.Kind != "string" || !ValidSecretName(a.Val.Str) {
					continue
				}
				if err := o.CheckSecretFile(a.Val.Str); err != nil {
					add(a.Val.Line, a.Val.Col, "secret_file", err.Error())
				}
			}
		}
	}
	sort.Slice(doc.Hosts, func(i, j int) bool { return doc.Hosts[i].Name < doc.Hosts[j].Name })
	sort.Slice(doc.Clusters, func(i, j int) bool { return doc.Clusters[i].Name < doc.Clusters[j].Name })
	sort.Slice(doc.Accounts, func(i, j int) bool { return doc.Accounts[i].Name < doc.Accounts[j].Name })
	return doc, sortedErrors(errs)
}

func compileSSHHost(b Block, hard *hardSink) (*SSHHostTarget, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	if !targetNameRe.MatchString(b.Label) {
		add(b.LabelLine, b.LabelCol, "bad_name", "invalid host name "+b.Label)
	} else if !asciiLower(b.Label) {
		hard.add(add, b.LabelLine, b.LabelCol, CodeNameAlphabet, "host name "+quote(b.Label)+" must use lowercase letters only (a to z, 0 to 9, . _ -), so that rules match it the same way everywhere")
	}
	h := &SSHHostTarget{Name: b.Label}
	if a, ok := findAttr(&b, "address", add); ok {
		if s, ok2 := stringScalar(a.Val, add); ok2 {
			if s == "" {
				add(a.Val.Line, a.Val.Col, "missing", "address is required")
			}
			h.Address = s
		}
	} else {
		add(b.IdentLine, b.IdentCol, "missing", "address is required")
	}
	if a, ok := findAttr(&b, "host_keys", add); ok {
		if list := stringList(a.Val, add); list != nil {
			if len(list) == 0 {
				add(a.Val.Line, a.Val.Col, "missing", "host_keys needs at least one key")
			}
			for _, k := range list {
				if !strings.Contains(k, " ") {
					add(a.Val.Line, a.Val.Col, "bad_type", "invalid host key entry "+quote(k))
				}
			}
			h.HostKeys = list
		}
	} else {
		add(b.IdentLine, b.IdentCol, "missing", "host_keys is required")
	}
	if a, ok := findAttr(&b, "logins", add); ok {
		if list := stringList(a.Val, add); list != nil {
			if len(list) == 0 {
				add(a.Val.Line, a.Val.Col, "missing", "logins needs at least one login")
			}
			for _, l := range list {
				if !loginAlphabetOK(l) {
					hard.add(add, a.Val.Line, a.Val.Col, CodeNameAlphabet, "login "+quote(l)+" of host "+b.Label+" must use lowercase ASCII letters, digits and . _ - only, 1 to 64 characters, and start with a letter, digit or _")
				}
			}
			h.Logins = list
		}
	} else {
		add(b.IdentLine, b.IdentCol, "missing", "logins is required")
	}
	for _, a := range b.Attrs {
		switch a.Name {
		case "address", "host_keys", "logins":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return h, nil
}

func compileClusterTarget(b Block, o TargetsOptions) (*K8sClusterTarget, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	if !targetNameRe.MatchString(b.Label) {
		add(b.LabelLine, b.LabelCol, "bad_name", "invalid cluster name "+b.Label)
	} else if !asciiLower(b.Label) {
		o.hard.add(add, b.LabelLine, b.LabelCol, CodeNameAlphabet, "cluster name "+quote(b.Label)+" must use lowercase letters only (a to z, 0 to 9, . _ -)")
	}
	c := &K8sClusterTarget{Name: b.Label, Mode: "direct"}
	str := func(name string, dst *string, required bool) *Attr {
		a, ok := findAttr(&b, name, add)
		if !ok {
			if required {
				add(b.IdentLine, b.IdentCol, "missing", name+" is required")
			}
			return nil
		}
		if s, ok2 := stringScalar(a.Val, add); ok2 {
			if s == "" && required {
				add(a.Val.Line, a.Val.Col, "missing", name+" is required")
			}
			*dst = s
		}
		return a
	}
	if a := str("api", &c.API, true); a != nil && c.API != "" {
		u, err := url.Parse(c.API)
		switch {
		case err != nil:
			add(a.Val.Line, a.Val.Col, "bad_type", "api is not a URL")
		case u.Scheme != "https":
			add(a.Val.Line, a.Val.Col, "bad_type", "api must be an https URL: aja does not talk to a cluster in plain text")
		}
	}
	var modeAttr *Attr
	if a, ok := findAttr(&b, "mode", add); ok {
		modeAttr = a
		if s, ok2 := stringScalar(a.Val, add); ok2 {
			if s != "direct" && s != "operator" {
				add(a.Val.Line, a.Val.Col, "bad_type", "mode must be \"direct\" or \"operator\"")
			} else {
				c.Mode = s
			}
		}
	}
	_ = modeAttr
	for _, name := range []string{"ca_file", "token_file"} {
		dst := &c.CAFile
		if name == "token_file" {
			dst = &c.TokenFile
		}
		if a := str(name, dst, true); a != nil && *dst != "" && !ValidSecretName(*dst) {
			add(a.Val.Line, a.Val.Col, "bad_secret_name", name+" is the name of a file in the targets directory of the secrets directory: a plain file name, with no slash, no .. and no leading dot")
		}
	}
	str("identity_namespace", &c.IdentityNamespace, true)
	seenNS := map[string]bool{}
	for _, nb := range b.Blocks {
		if nb.Name != "namespace" {
			add(nb.IdentLine, nb.IdentCol, "unknown_item", "unknown block "+nb.Name)
			continue
		}
		if seenNS[nb.Label] {
			add(nb.LabelLine, nb.LabelCol, "duplicate_name", "duplicate namespace \""+nb.Label+"\"")
			continue
		}
		seenNS[nb.Label] = true
		if !targetNameRe.MatchString(nb.Label) {
			add(nb.LabelLine, nb.LabelCol, "bad_name", "invalid namespace name "+nb.Label)
		} else if !asciiLower(nb.Label) {
			o.hard.add(add, nb.LabelLine, nb.LabelCol, CodeNameAlphabet, "namespace name "+quote(nb.Label)+" must use lowercase letters only (a to z, 0 to 9, . _ -)")
		}
		if nb.Label == c.IdentityNamespace && c.IdentityNamespace != "" {
			add(nb.LabelLine, nb.LabelCol, "bad_name", "identity_namespace "+nb.Label+" must not be a target namespace")
		}
		ns := K8sNamespaceTarget{Name: nb.Label, Resources: []K8sResourceTarget{}}
		for _, a := range nb.Attrs {
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
		seenRes := map[string]bool{}
		for _, rb := range nb.Blocks {
			if rb.Name != "resource" {
				add(rb.IdentLine, rb.IdentCol, "unknown_item", "unknown block "+rb.Name)
				continue
			}
			if seenRes[rb.Label] {
				add(rb.LabelLine, rb.LabelCol, "duplicate_name", "duplicate resource \""+rb.Label+"\"")
				continue
			}
			seenRes[rb.Label] = true
			if rb.Label == "" {
				add(rb.IdentLine, rb.IdentCol, "missing", "a resource block needs the resource as its label")
			}
			if why := checkK8sWildcards("resource", []string{rb.Label}); why != "" {
				o.hard.add(add, rb.LabelLine, rb.LabelCol, CodeWildcardK8s, why)
			}
			res := K8sResourceTarget{Name: rb.Label}
			if a, ok := findAttr(&rb, "verbs", add); ok {
				if list := stringList(a.Val, add); list != nil {
					res.Verbs = list
					if why := checkK8sWildcards("verb", list); why != "" {
						o.hard.add(add, a.Val.Line, a.Val.Col, CodeWildcardK8s, "resource "+rb.Label+": "+why)
					}
				}
			} else {
				add(rb.IdentLine, rb.IdentCol, "missing", "verbs is required")
			}
			for _, a := range rb.Attrs {
				if a.Name != "verbs" {
					add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
				}
			}
			for _, x := range rb.Blocks {
				add(x.IdentLine, x.IdentCol, "unknown_item", "unknown block "+x.Name)
			}
			ns.Resources = append(ns.Resources, res)
		}
		sort.Slice(ns.Resources, func(i, j int) bool { return ns.Resources[i].Name < ns.Resources[j].Name })
		c.Namespaces = append(c.Namespaces, ns)
	}
	sort.Slice(c.Namespaces, func(i, j int) bool { return c.Namespaces[i].Name < c.Namespaces[j].Name })
	for _, a := range b.Attrs {
		switch a.Name {
		case "api", "mode", "ca_file", "token_file", "identity_namespace":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return c, nil
}

func compileAWSAccount(b Block, connectorMax int) (*AWSAccountTarget, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	if !awsNameRe.MatchString(b.Label) {
		add(b.LabelLine, b.LabelCol, "bad_name", "invalid account name "+b.Label)
	}
	acct := &AWSAccountTarget{Name: b.Label}
	if a, ok := findAttr(&b, "id", add); ok {
		if s, ok2 := stringScalar(a.Val, add); ok2 {
			if !awsAcctRe.MatchString(s) {
				add(a.Val.Line, a.Val.Col, "bad_type", "id must be 12 digits")
			}
			acct.ID = s
		}
	} else {
		add(b.IdentLine, b.IdentCol, "missing", "id is required")
	}
	if a, ok := findAttr(&b, "saml_provider_arn", add); ok {
		if s, ok2 := stringScalar(a.Val, add); ok2 {
			m := awsProvRe.FindStringSubmatch(s)
			switch {
			case m == nil:
				add(a.Val.Line, a.Val.Col, "bad_type", "saml_provider_arn must look like arn:aws:iam::<id>:saml-provider/aja")
			case acct.ID != "" && m[1] != acct.ID:
				add(a.Val.Line, a.Val.Col, "bad_type", "saml_provider_arn names account "+m[1]+", not "+acct.ID)
			}
			acct.SAMLProviderARN = s
		}
	} else {
		add(b.IdentLine, b.IdentCol, "missing", "saml_provider_arn is required")
	}
	seenRole := map[string]bool{}
	for _, rb := range b.Blocks {
		if rb.Name != "role" {
			add(rb.IdentLine, rb.IdentCol, "unknown_item", "unknown block "+rb.Name)
			continue
		}
		if seenRole[rb.Label] {
			add(rb.LabelLine, rb.LabelCol, "duplicate_name", "duplicate role \""+rb.Label+"\"")
			continue
		}
		seenRole[rb.Label] = true
		if !awsNameRe.MatchString(rb.Label) {
			add(rb.LabelLine, rb.LabelCol, "bad_name", "invalid role name "+rb.Label)
		}
		role := AWSRoleTarget{Name: rb.Label}
		if a, ok := findAttr(&rb, "arn", add); ok {
			if s, ok2 := stringScalar(a.Val, add); ok2 {
				m := awsRoleRe.FindStringSubmatch(s)
				switch {
				case m == nil:
					add(a.Val.Line, a.Val.Col, "bad_type", "arn is not a valid IAM role ARN")
				case acct.ID != "" && m[1] != acct.ID:
					add(a.Val.Line, a.Val.Col, "bad_type", "arn names account "+m[1]+", not "+acct.ID)
				}
				role.ARN = s
			}
		} else {
			add(rb.IdentLine, rb.IdentCol, "missing", "arn is required")
		}
		if a, ok := findAttr(&rb, "max_ttl", add); ok {
			if s, ok2 := stringScalar(a.Val, add); ok2 {
				switch {
				case !validDuration(s):
					add(a.Val.Line, a.Val.Col, "bad_type", "max_ttl is not a duration")
				default:
					n := durationSeconds(s)
					switch {
					case n < 900 || n > 43200:
						add(a.Val.Line, a.Val.Col, "bad_type", "max_ttl must be between 15m and 12h")
					case n > connectorMax:
						add(a.Val.Line, a.Val.Col, "exceeds_connector", "max_ttl exceeds the AWS connector limit")
					default:
						role.MaxTTL = n
					}
				}
			}
		}
		for _, f := range []struct {
			name string
			dst  *[]string
		}{{"allowed_actions", &role.AllowedActions}, {"allowed_resources", &role.AllowedResources}} {
			a, ok := findAttr(&rb, f.name, add)
			if !ok {
				add(rb.IdentLine, rb.IdentCol, "missing", f.name+" is required")
				continue
			}
			if list := stringList(a.Val, add); list != nil {
				if len(list) == 0 {
					add(a.Val.Line, a.Val.Col, "missing", f.name+" needs at least one entry")
				}
				*f.dst = list
			}
		}
		for _, a := range rb.Attrs {
			switch a.Name {
			case "arn", "max_ttl", "allowed_actions", "allowed_resources":
			default:
				add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
			}
		}
		for _, x := range rb.Blocks {
			add(x.IdentLine, x.IdentCol, "unknown_item", "unknown block "+x.Name)
		}
		acct.Roles = append(acct.Roles, role)
	}
	if len(acct.Roles) == 0 {
		add(b.IdentLine, b.IdentCol, "missing", "an account needs at least one role block")
	}
	sort.Slice(acct.Roles, func(i, j int) bool { return acct.Roles[i].Name < acct.Roles[j].Name })
	for _, a := range b.Attrs {
		switch a.Name {
		case "id", "saml_provider_arn":
		default:
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return acct, nil
}

func compileLimits(b Block) (*Limits, []Error) {
	errs := []Error{}
	add := func(line, col int, code, msg string) {
		errs = append(errs, Error{Line: line, Col: col, Code: code, Msg: msg})
	}
	l := &Limits{SSHMaxTTL: DefaultSSHMaxTTL, K8sMaxTTL: DefaultK8sMaxTTL}
	for _, f := range []struct {
		name string
		dst  *int
	}{{"ssh_max_ttl", &l.SSHMaxTTL}, {"k8s_max_ttl", &l.K8sMaxTTL}} {
		a, ok := findAttr(&b, f.name, add)
		if !ok {
			continue
		}
		s, ok2 := stringScalar(a.Val, add)
		if !ok2 {
			continue
		}
		if !validDuration(s) {
			add(a.Val.Line, a.Val.Col, "bad_type", f.name+" is not a duration")
			continue
		}
		*f.dst = durationSeconds(s)
	}
	for _, a := range b.Attrs {
		if a.Name != "ssh_max_ttl" && a.Name != "k8s_max_ttl" {
			add(a.IdentLine, a.IdentCol, "unknown_item", "unknown attribute "+a.Name)
		}
	}
	for _, bb := range b.Blocks {
		add(bb.IdentLine, bb.IdentCol, "unknown_item", "unknown block "+bb.Name)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return l, nil
}

// Ceilings turns the targets into the ceilings the rule compiler checks a
// rule against. The lists are sorted, so the ceilings are deterministic.
// awsMax is the AWS connector limit in seconds (0: 1 h).
func (d *TargetsDoc) Ceilings(awsMax int) Ceilings {
	if awsMax <= 0 {
		awsMax = 3600
	}
	ceil := Ceilings{MaxTTL: d.Limits.SSHMaxTTL, K8sMaxTTL: d.Limits.K8sMaxTTL}
	for _, h := range d.Hosts {
		logins := append([]string(nil), h.Logins...)
		sort.Strings(logins)
		ceil.Hosts = append(ceil.Hosts, HostCeiling{Name: h.Name, Logins: logins})
	}
	for _, c := range d.Clusters {
		var nss []NSCeiling
		for _, ns := range c.Namespaces {
			res := make(map[string][]string, len(ns.Resources))
			for _, r := range ns.Resources {
				res[r.Name] = append([]string(nil), r.Verbs...)
			}
			nss = append(nss, NSCeiling{Name: ns.Name, Resources: res})
		}
		ceil.Clusters = append(ceil.Clusters, ClusterCeiling{Name: c.Name, Namespaces: nss})
	}
	for _, a := range d.Accounts {
		ac := AWSAccountCeiling{Name: a.Name}
		for _, r := range a.Roles {
			max := r.MaxTTL
			if max == 0 {
				max = awsMax
			}
			ac.Roles = append(ac.Roles, AWSRoleCeiling{
				Name:      r.Name,
				Actions:   sortedCopyStrings(r.AllowedActions),
				Resources: sortedCopyStrings(r.AllowedResources),
				MaxTTL:    max,
			})
		}
		ceil.AWSAccounts = append(ceil.AWSAccounts, ac)
	}
	return ceil
}

func sortedCopyStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Format.

// FormatTargets writes the canonical Targets text: limits, ssh hosts,
// clusters, then aws accounts, each by name.
func FormatTargets(d *TargetsDoc) []byte {
	var b strings.Builder
	sections := 0
	sep := func() {
		if sections > 0 {
			b.WriteByte('\n')
		}
		sections++
	}
	if d.Limits.SSHMaxTTL != DefaultSSHMaxTTL || d.Limits.K8sMaxTTL != DefaultK8sMaxTTL {
		sep()
		var attrs []lineItem
		if d.Limits.SSHMaxTTL != 0 {
			attrs = append(attrs, lineItem{name: "ssh_max_ttl", value: quote(secondsToDuration(d.Limits.SSHMaxTTL))})
		}
		if d.Limits.K8sMaxTTL != 0 {
			attrs = append(attrs, lineItem{name: "k8s_max_ttl", value: quote(secondsToDuration(d.Limits.K8sMaxTTL))})
		}
		writeBlock(&b, "limits", "", "", attrs)
	}
	hosts := append([]SSHHostTarget(nil), d.Hosts...)
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	for _, h := range hosts {
		sep()
		writeBlock(&b, "ssh_host", h.Name, "", []lineItem{
			{name: "address", value: quote(h.Address)},
			{name: "host_keys", items: emptyIfNil(h.HostKeys)},
			{name: "logins", items: emptyIfNil(h.Logins)},
		})
	}
	clusters := append([]K8sClusterTarget(nil), d.Clusters...)
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].Name < clusters[j].Name })
	for _, c := range clusters {
		sep()
		writeCluster(&b, c)
	}
	accts := append([]AWSAccountTarget(nil), d.Accounts...)
	sort.Slice(accts, func(i, j int) bool { return accts[i].Name < accts[j].Name })
	for _, a := range accts {
		sep()
		writeAWSAccount(&b, a)
	}
	return finishText(&b)
}

// writeNested writes a nested block's lines with an extra indent. It is
// writeBlock for a block inside a block.
func writeNested(b *strings.Builder, indent, name, label string, attrs []lineItem, children func()) {
	header := indent + name
	if label != "" {
		header += " " + quote(label)
	}
	b.WriteString(header + " {\n")
	maxLen := 0
	for _, a := range attrs {
		if len(a.name) > maxLen {
			maxLen = len(a.name)
		}
	}
	for _, a := range attrs {
		writeAttrLine(b, indent+"  ", a, maxLen)
	}
	if children != nil {
		children()
	}
	b.WriteString(indent + "}\n")
}

func writeCluster(b *strings.Builder, c K8sClusterTarget) {
	attrs := []lineItem{{name: "api", value: quote(c.API)}}
	if c.Mode != "" && c.Mode != "direct" {
		attrs = append(attrs, lineItem{name: "mode", value: quote(c.Mode)})
	}
	attrs = append(attrs,
		lineItem{name: "ca_file", value: quote(c.CAFile)},
		lineItem{name: "token_file", value: quote(c.TokenFile)},
		lineItem{name: "identity_namespace", value: quote(c.IdentityNamespace)},
	)
	nss := append([]K8sNamespaceTarget(nil), c.Namespaces...)
	sort.Slice(nss, func(i, j int) bool { return nss[i].Name < nss[j].Name })
	writeNested(b, "", "cluster", c.Name, attrs, func() {
		for _, ns := range nss {
			writeNested(b, "  ", "namespace", ns.Name, nil, func() {
				res := append([]K8sResourceTarget(nil), ns.Resources...)
				sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
				for _, r := range res {
					writeNested(b, "    ", "resource", r.Name, []lineItem{{name: "verbs", items: emptyIfNil(r.Verbs)}}, nil)
				}
			})
		}
	})
}

func writeAWSAccount(b *strings.Builder, a AWSAccountTarget) {
	attrs := []lineItem{
		{name: "id", value: quote(a.ID)},
		{name: "saml_provider_arn", value: quote(a.SAMLProviderARN)},
	}
	roles := append([]AWSRoleTarget(nil), a.Roles...)
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })
	writeNested(b, "", "aws_account", a.Name, attrs, func() {
		for _, r := range roles {
			ra := []lineItem{{name: "arn", value: quote(r.ARN)}}
			if r.MaxTTL != 0 {
				ra = append(ra, lineItem{name: "max_ttl", value: quote(secondsToDuration(r.MaxTTL))})
			}
			ra = append(ra,
				lineItem{name: "allowed_actions", items: emptyIfNil(r.AllowedActions)},
				lineItem{name: "allowed_resources", items: emptyIfNil(r.AllowedResources)},
			)
			writeNested(b, "  ", "role", r.Name, ra, nil)
		}
	})
}

// loginRe is the alphabet of a login: lowercase ASCII, digits and . _ -. It
// is the alphabet that the glob of a rule matches (and the underscore, which
// a literal rule matches), so a deny rule and a request see the same text.
var loginRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]{0,63}$`)

func loginAlphabetOK(l string) bool { return loginRe.MatchString(l) }
