package server

// The operator trust values: what a cluster admin gives the Helm chart of
// aja-operator so that the cluster trusts the right passkeys. aja has the
// public keys, so aja writes them out; the admin does not copy them from a
// state file by hand.
//
// The export is a convenience, not a root of trust. At setup the admin trusts
// aja to show the right keys (the way a person accepts an SSH host key the
// first time). The fingerprint in each entry catches mistakes and old exports:
// it is the one on the person's passkeys page and in the operator log. aja
// serves all three, so it does not catch an aja that was compromised at setup.

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
)

// Errors of OperatorValues. The API maps them to a status and a code.
var (
	ErrOperatorValuesUnknownCluster = errors.New("unknown cluster")
	ErrOperatorValuesNotOperator    = errors.New("the cluster is not in operator mode")
)

// OperatorValuesInput is everything the export reads. A running server and the
// offline command fill it from the same sources: the compiled model and the
// passkeys.
type OperatorValuesInput struct {
	Cluster         string
	Targets         *policy.TargetsDoc
	Policy          *policy.Policy
	Passkeys        passkey.PasskeyFile
	BootstrapPerson string // owner of a passkey that names no person (older files)
	RPID            string
	Origin          string
}

// OperatorValues returns the YAML for `helm install aja-operator -f`: a
// `trust:` block with the cluster, the relying party and one approver entry
// per passkey of every person who can approve Kubernetes grants on the
// cluster. It holds public keys and credential ids only.
//
// Who can approve is read the way the evaluator reads it. A request for the
// cluster is covered by the rules that have a k8s block for that cluster and
// that are not allow or deny rules (an operator-mode cluster never
// pre-approves, so an allow rule gives nobody the power to approve). The
// approvers of those rules (teams and role:owner or role:admin entries) are
// expanded with policy.ApproverSet, the function that approvals_required in
// the grant is computed from. Agents never appear: they cannot sign with a
// passkey, and the operator accepts passkey assertions only. A person who is
// in several teams is listed once; every passkey of the person is listed, so
// a person with two passkeys has two entries.
//
// The cluster has one approver list and one quorum for all of its grants. The
// list is the union over the rules for the cluster, so it is a superset of who
// can approve any one request, and the quorum is the largest that any rule asks
// for (the operator takes the larger of it and the number in the signed grant,
// which aja writes). The returned warnings, and comments in the text, say so
// when the rules for the cluster differ.
func OperatorValues(in OperatorValuesInput) (text string, warnings []string, err error) {
	var cl *policy.K8sClusterTarget
	if in.Targets != nil {
		for i := range in.Targets.Clusters {
			if in.Targets.Clusters[i].Name == in.Cluster {
				cl = &in.Targets.Clusters[i]
			}
		}
	}
	if cl == nil {
		return "", nil, ErrOperatorValuesUnknownCluster
	}
	if cl.Mode != "operator" {
		return "", nil, ErrOperatorValuesNotOperator
	}

	people, floor, warnings := operatorApproverPeople(in.Policy, in.Cluster)

	// One entry per passkey, in a stable order: person, then credential id.
	type entry struct {
		person string
		pk     passkey.Passkey
		fp     string
	}
	var entries []entry
	distinct := map[string]bool{}
	for _, pk := range in.Passkeys {
		person := pk.Person
		if person == "" {
			person = in.BootstrapPerson
		}
		if !people[person] {
			continue
		}
		fp, err := passkey.Fingerprint(pk.PublicKeySPKI)
		if err != nil {
			// A key that cannot be read must not reach the cluster; the
			// cluster could not use it either.
			continue
		}
		entries = append(entries, entry{person, pk, fp})
		distinct[person] = true
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].person != entries[j].person {
			return entries[i].person < entries[j].person
		}
		return entries[i].pk.CredentialID < entries[j].pk.CredentialID
	})

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("# Trust values for aja-operator in the cluster %s.", yamlComment(in.Cluster))
	line("# Public keys and credential ids only: nothing in this file is secret.")
	line("# Use it as a Helm values file: helm install aja-operator ... -f this-file.yaml")
	line("# Each approver has a fingerprint. It is the same as on the Passkeys page in aja and in")
	line("# the line that the operator logs. That catches mistakes and old exports, not an aja")
	line("# that was already compromised. Also check that the operator log lists each person once")
	line("# for each passkey that they own, and make one real test approval.")
	line("trust:")
	line("  cluster: %s", yamlString(in.Cluster))
	line("  api_server: %s", yamlString(cl.API))
	line("  rp_id: %s", yamlString(in.RPID))
	line("  origin: %s", yamlString(in.Origin))
	if cl.IdentityNamespace != "" {
		line("  identity_namespace: %s", yamlString(cl.IdentityNamespace))
	}
	// The cluster enforces one quorum and one approver list for all of its
	// grants, whatever the rules in aja say. Each warning is a comment above
	// the value it is about, and is returned too (the CLI prints it).
	if floor > 0 {
		line("  # The most approvals that any rule for this cluster asks for. The operator takes")
		line("  # the larger of this and the number in each signed grant. aja writes the number")
		line("  # in the grant, so the cluster must not rely on it for its minimum.")
		line("  required_approvals: %d", floor)
		if floor > len(distinct) {
			w := fmt.Sprintf("WARNING: %d approvals are needed but only %d people below have a passkey. The operator will not start until more of the approvers have made a passkey.", floor, len(distinct))
			warnings = append(warnings, w)
		}
	} else {
		line("  # required_approvals is left out: no rule in the Rules text covers this cluster, so")
		line("  # aja has no number to give. The chart default (1) applies.")
	}
	for _, w := range warnings {
		for _, l := range wrapComment(w, 88) {
			line("  # %s", l)
		}
	}
	if len(entries) == 0 {
		line("  # No person who can approve for this cluster has a passkey yet. The operator will")
		line("  # not start without at least one approver. Make the passkeys first, then export again.")
		line("  approvers: []")
		return b.String(), warnings, nil
	}
	line("  approvers:")
	for _, e := range entries {
		line("    # %s, passkey %s: %s", yamlComment(e.person), yamlComment(e.pk.Name), e.fp)
		line("    - name: %s", yamlString(e.person))
		line("      credential_id: %s", yamlString(e.pk.CredentialID))
		line("      public_key_spki: %s", yamlString(e.pk.PublicKeySPKI))
		line("      alg: %d", e.pk.Alg)
	}
	return b.String(), warnings, nil
}

// wrapComment splits s into lines of at most width characters at spaces.
func wrapComment(s string, width int) []string {
	var out []string
	cur := ""
	for _, w := range strings.Fields(s) {
		if cur != "" && len(cur)+1+len(w) > width {
			out = append(out, cur)
			cur = ""
		}
		if cur != "" {
			cur += " "
		}
		cur += w
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// operatorApproverPeople returns the people who can approve Kubernetes grants
// on the cluster under the policy, the most approvals that any covering rule
// asks for (0 when no rule covers the cluster) and the warnings.
//
// The operator takes the larger of the trust value and the number in each
// signed grant. aja writes the number in the grant, so a compromised aja can
// write 1. The trust value is what the cluster enforces whatever aja says, so
// it is the largest number: the safe side. The cluster also has one approver
// list for all grants, so the people of all covering rules are in it. Each
// warning says what that means when the rules differ.
func operatorApproverPeople(p *policy.Policy, cluster string) (people map[string]bool, floor int, warnings []string) {
	people = map[string]bool{}
	if p == nil {
		return people, 0, nil
	}
	type covering struct {
		name   string
		quorum int
		people map[string]bool
	}
	var rules []covering
	for _, r := range p.Rules {
		if r.K8s == nil || r.K8s.Cluster != cluster || r.Decision == "allow" || r.Decision == "deny" {
			continue
		}
		set, _ := policy.ApproverSet(p, r.Approvers)
		own := map[string]bool{}
		for who := range set {
			if strings.HasPrefix(who, "agent:") {
				continue
			}
			own[who] = true
			people[who] = true
		}
		// approvalsRequired is the number aja puts into a grant that matches
		// only this rule.
		n := approvalsRequired(p, []policy.Requirement{{Rule: r.Name, Approvers: r.Approvers, Approvals: r.Approvals}})
		rules = append(rules, covering{r.Name, n, own})
		if n > floor {
			floor = n
		}
	}
	var fewer []string
	differ := false
	for _, r := range rules {
		if r.quorum < floor {
			fewer = append(fewer, fmt.Sprintf("%s (%d)", yamlComment(r.name), r.quorum))
		}
		if !sameSet(r.people, rules[0].people) {
			differ = true
		}
	}
	if len(fewer) > 0 {
		warnings = append(warnings, fmt.Sprintf("WARNING: the rules for this cluster ask for different numbers of approvals. The cluster enforces %d for every grant. The rules that ask for fewer are: %s. Their grants are refused by the operator until they ask for %d approvals, or until you split the rules between two clusters.", floor, strings.Join(fewer, ", "), floor))
	}
	if differ {
		warnings = append(warnings, "WARNING: the rules for this cluster have different approvers. The cluster cannot tell the rules apart. Every person in the list below may approve any grant within the namespace ceiling of the operator. Split the namespaces or the clusters if that matters.")
	}
	return people, floor, warnings
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// yamlString writes s as a YAML double-quoted scalar. Every value is quoted, so
// no name or key can be read as another type or as more YAML.
func yamlString(s string) string { return strconv.Quote(s) }

// yamlComment makes s safe to put in a comment: one line, no control
// characters (a person's name or a passkey's name is typed by a person).
func yamlComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
	return strconv.Quote(s)
}

// handleOperatorValues: GET /api/targets/k8s/{name}/operator-values (session
// auth). The same people may read it as may read the Targets text (owners,
// admins and Targets approvers). The answer is text/yaml.
func (s *Server) handleOperatorValues(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.canSeeModelTexts(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	pks := append(passkey.PasskeyFile(nil), s.passkeys...)
	in := OperatorValuesInput{
		Cluster:         r.PathValue("name"),
		Targets:         s.ps.targets,
		Policy:          s.ps.model,
		Passkeys:        pks,
		BootstrapPerson: s.cfg.BootstrapPerson,
		RPID:            s.cfg.RPID,
		Origin:          s.origin,
	}
	s.mu.Unlock()
	out, _, err := OperatorValues(in)
	switch {
	case errors.Is(err, ErrOperatorValuesUnknownCluster):
		writeError(w, http.StatusNotFound, "unknown_cluster")
		return
	case errors.Is(err, ErrOperatorValuesNotOperator):
		writeError(w, http.StatusConflict, "not_operator_mode")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(out))
}
