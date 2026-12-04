// Package controller implements the AccessGrant reconcile state machine.
// It depends only on the Cluster interface, so tests use an in-memory fake;
// *kube.Conn satisfies it.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/ajahq/aja/operator/internal/kube"
	"github.com/ajahq/aja/operator/internal/passkey"
	"github.com/ajahq/aja/operator/internal/seal"
	"github.com/ajahq/aja/operator/internal/trust"
)

// Cluster is exactly the set of API calls the controller needs. Create*
// write the created object (with its UID) back into the argument; Delete*
// with a non-empty uid delete only an object that still has that UID and
// fail with a conflict otherwise; Get* return the metadata or a not-found
// error.
type Cluster interface {
	ListAccessGrants(ctx context.Context) ([]kube.AccessGrant, error)
	PatchAccessGrantStatus(ctx context.Context, name string, status kube.AccessGrantStatus) error
	CreateServiceAccount(ctx context.Context, sa *kube.ServiceAccount) error
	DeleteServiceAccount(ctx context.Context, namespace, name, uid string) error
	CreateRole(ctx context.Context, role *kube.Role) error
	GetRole(ctx context.Context, namespace, name string) (*kube.ObjectMeta, error)
	DeleteRole(ctx context.Context, namespace, name, uid string) error
	CreateRoleBinding(ctx context.Context, rb *kube.RoleBinding) error
	GetRoleBinding(ctx context.Context, namespace, name string) (*kube.ObjectMeta, error)
	DeleteRoleBinding(ctx context.Context, namespace, name, uid string) error
	CreateToken(ctx context.Context, namespace, name string, expirationSeconds int) (*kube.TokenRequestStatus, error)
}

// ConfigMapCluster is the Cluster capability for the issued-grant record: the
// ConfigMap in the operator's own namespace that lists the grants this
// operator has issued. It is kept apart from Cluster on purpose: a Cluster
// that cannot store the record must fail closed (the grant is not issued at
// all) instead of issuing without recording it. The controller asks for the
// capability with a type assertion and refuses to issue without it.
type ConfigMapCluster interface {
	GetConfigMap(ctx context.Context, namespace, name string) (*kube.ConfigMap, error)
	CreateConfigMap(ctx context.Context, cm *kube.ConfigMap) error
	UpdateConfigMap(ctx context.Context, cm *kube.ConfigMap) error
}

// Controller reconciles AccessGrants.
type Controller struct {
	Cluster Cluster
	Trust   func() *trust.Config
	Now     func() time.Time
	Log     func(event map[string]any)
	// Namespace is the operator's own namespace: the issued-grant record
	// lives there. When it is empty the namespace is read from
	// POD_NAMESPACE.
	Namespace string
}

// issuedConfigMapName is the name of the ConfigMap, in the operator's own
// namespace, that records the grants this operator has issued.
const issuedConfigMapName = "aja-operator-issued"

// reasonAlreadyIssued is the rejection reason for a grant id that was
// already issued.
const reasonAlreadyIssued = "already_issued"

// Object name prefixes. The ServiceAccount name is fixed by the grant
// document (service_account is identity/aja-<id suffix>, checked by Verify).
// The Role and RoleBinding take a prefix of their own, so that no grant id
// can produce "aja-operator": the name of the operator's own Role and
// RoleBinding in every ceiling namespace.
const (
	saPrefix   = "aja-"
	rolePrefix = "ajag-"
)

// objectNames locates a grant's three objects: the Role and RoleBinding
// (same name, in the grant namespace) and the ServiceAccount (in the identity
// namespace).
type objectNames struct {
	ns, role string
	saNS, sa string
}

// namesFromGrant derives the object names from a verified grant.
func namesFromGrant(grant *trust.Grant) objectNames {
	suffix := strings.TrimPrefix(grant.ID, "req_")
	saNS, _, ok := strings.Cut(grant.ServiceAccount, "/")
	if !ok {
		saNS = ""
	}
	return objectNames{ns: grant.Namespace, role: rolePrefix + suffix, saNS: saNS, sa: saPrefix + suffix}
}

// namesFromStatus derives the object names from the status recorded at issue
// time (namespace and serviceAccount), the only source expiry trusts: the
// spec is never read, so an edited spec cannot redirect the deletes, and
// nothing is re-derived from metadata.name.
func namesFromStatus(st kube.AccessGrantStatus) (objectNames, error) {
	parts := strings.SplitN(st.ServiceAccount, "/", 2)
	if st.Namespace == "" || len(parts) != 2 || parts[0] == "" || !strings.HasPrefix(parts[1], saPrefix) || len(parts[1]) == len(saPrefix) {
		return objectNames{}, errors.New("controller: status incomplete: namespace and serviceAccount must be set")
	}
	suffix := parts[1][len(saPrefix):]
	return objectNames{ns: st.Namespace, role: rolePrefix + suffix, saNS: parts[0], sa: parts[1]}, nil
}

// ListError is the error ReconcileAll returns when the AccessGrants could not
// be listed: the tick reconciled nothing. Any other error is one grant's.
type ListError struct{ Err error }

func (e *ListError) Error() string { return "controller: list AccessGrants: " + e.Err.Error() }
func (e *ListError) Unwrap() error { return e.Err }

// ReconcileAll lists every AccessGrant and reconciles each one. A failure on
// one grant never stops the others.
func (c *Controller) ReconcileAll(ctx context.Context) error {
	grants, err := c.Cluster.ListAccessGrants(ctx)
	if err != nil {
		return &ListError{Err: err}
	}
	now := c.Now()
	var firstErr error
	for i := range grants {
		if err := c.reconcile(ctx, &grants[i], now); err != nil {
			c.Log(map[string]any{"event": "error", "grant": grants[i].Metadata.Name, "error": err.Error()})
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// reconcile runs the state machine for one grant.
func (c *Controller) reconcile(ctx context.Context, g *kube.AccessGrant, now time.Time) error {
	switch g.Status.Phase {
	case "":
		// A grant is issued at most once: the grant id is recorded in the
		// operator's issued-grant record before anything is created, so a
		// grant deleted and recreated with the same name and spec (a replay
		// by a compromised aja) is rejected instead of issued twice.
		return c.reconcileNew(ctx, g, now)
	case "Issued":
		if now.Unix() >= g.Status.ExpiresAt {
			return c.expire(ctx, g)
		}
		return nil
	default:
		// Rejected and Expired: nothing, ever. A grant is issued at most once.
		return nil
	}
}

// reconcileNew verifies and, if valid, issues a new grant.
func (c *Controller) reconcileNew(ctx context.Context, g *kube.AccessGrant, now time.Time) error {
	cfg := c.Trust()
	spec := trust.Spec{
		Grant:     g.Spec.Grant,
		Approvals: toAssertions(g.Spec.Approvals),
	}
	grant, verr := trust.Verify(cfg, g.Metadata.Name, spec, now)
	if verr != nil {
		reason := trust.Code(verr)
		if reason == "" {
			reason = "issue_failed"
		}
		// On error the status carries the grantDigest. The
		// bytes decoded only when verification got past bad_grant; the digest
		// is of the decoded bytes. bad_grant and unsupported_grant_version
		// leave the digest empty.
		digest := ""
		if reason != trust.ErrBadGrant && reason != trust.ErrUnsupportedVersion {
			if raw, derr := base64.StdEncoding.DecodeString(g.Spec.Grant); derr == nil {
				d := sha256.Sum256(raw)
				digest = hex.EncodeToString(d[:])
			}
		}
		return c.reject(ctx, g.Metadata.Name, reason, trust.Message(verr), digest)
	}

	// Replay protection: record the grant id before creating anything. A
	// grant id that was already recorded was issued before: it is rejected
	// and nothing is created.
	issued, rerr := c.recordIssued(ctx, grant, now)
	if rerr != nil {
		// The record could not be written: the grant stays unissued and is
		// retried on the next reconcile.
		return rerr
	}
	if issued {
		// The grant was issued before. Its objects may still be there: the
		// issue succeeded but the status patch failed (or the operator was
		// restarted in between), so the grant never reached the "Issued"
		// phase and was never expired. Delete them before rejecting the
		// replay, so that a replayed grant never leaves credentials behind.
		// Deleting an object that does not exist succeeds.
		if derr := c.cleanupIssued(ctx, namesFromGrant(grant), g.Metadata.UID); derr != nil {
			return derr
		}
		return c.reject(ctx, g.Metadata.Name, reasonAlreadyIssued, "", grant.DigestHex())
	}

	var made created
	st, ierr := c.issue(ctx, g, grant, now, &made)
	if ierr != nil {
		// Roll back exactly what this attempt created.
		if derr := c.rollback(ctx, namesFromGrant(grant), &made); derr != nil {
			return derr
		}
		return c.reject(ctx, g.Metadata.Name, "issue_failed", "", grant.DigestHex())
	}
	if perr := c.Cluster.PatchAccessGrantStatus(ctx, g.Metadata.Name, st); perr != nil {
		return perr
	}
	c.Log(map[string]any{
		"event":     "issued",
		"grant":     g.Metadata.Name,
		"agent":     grant.Agent,
		"namespace": grant.Namespace,
		"issuedAt":  st.IssuedAt,
		"expiresAt": st.ExpiresAt,
	})
	return nil
}

// reject patches the grant Rejected with reason, message and digest and logs it.
func (c *Controller) reject(ctx context.Context, name, reason, message, digest string) error {
	st := kube.AccessGrantStatus{Phase: "Rejected", Reason: reason, Message: message, GrantDigest: digest}
	if err := c.Cluster.PatchAccessGrantStatus(ctx, name, st); err != nil {
		return err
	}
	ev := map[string]any{"event": "rejected", "grant": name, "reason": reason}
	if message != "" {
		ev["message"] = message
	}
	c.Log(ev)
	return nil
}

// created records the objects one issue attempt created, with the UIDs the
// API server assigned, so that a rollback deletes those and nothing else.
type created struct {
	sa, role, rb *kube.ObjectMeta // nil when not created
}

// issue creates the ServiceAccount, Role and RoleBinding, requests a token,
// seals it and returns the Issued status. On the first failure it stops and
// reports it (the caller rolls back what made records and marks the grant
// Rejected).
func (c *Controller) issue(ctx context.Context, g *kube.AccessGrant, grant *trust.Grant, now time.Time, made *created) (kube.AccessGrantStatus, error) {
	names := namesFromGrant(grant)
	ns, saNS := names.ns, names.saNS
	// Labels take the AccessGrant's metadata.name (labels cannot contain
	// "_" either); object names derive from the verified grant's ID.
	labels := map[string]string{"aja.dev/grant": g.Metadata.Name}
	ownerRef := []kube.OwnerReference{
		{
			APIVersion: "aja.dev/v1alpha1",
			Kind:       "AccessGrant",
			Name:       g.Metadata.Name,
			UID:        g.Metadata.UID,
			Controller: new(true),
		},
	}

	sa := &kube.ServiceAccount{
		APIVersion: "v1",
		Kind:       "ServiceAccount",
		Metadata:   kube.ObjectMeta{Name: names.sa, Namespace: saNS, Labels: labels, OwnerReferences: ownerRef},
		// Nothing may mount this identity: the only token is the sealed one.
		Automount: new(false),
	}
	if err := c.Cluster.CreateServiceAccount(ctx, sa); err != nil {
		return kube.AccessGrantStatus{}, err
	}
	made.sa = &sa.Metadata

	role := &kube.Role{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "Role",
		Metadata:   kube.ObjectMeta{Name: names.role, Namespace: ns, Labels: labels, OwnerReferences: ownerRef},
		Rules:      rules(grant.RBACRules),
	}
	if err := c.Cluster.CreateRole(ctx, role); err != nil {
		return kube.AccessGrantStatus{}, err
	}
	made.role = &role.Metadata

	rb := &kube.RoleBinding{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "RoleBinding",
		Metadata:   kube.ObjectMeta{Name: names.role, Namespace: ns, Labels: labels, OwnerReferences: ownerRef},
		RoleRef:    kube.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: names.role},
		Subjects: []kube.Subject{
			{Kind: "ServiceAccount", Name: names.sa, Namespace: saNS},
		},
	}
	if err := c.Cluster.CreateRoleBinding(ctx, rb); err != nil {
		return kube.AccessGrantStatus{}, err
	}
	made.rb = &rb.Metadata

	// The TokenRequest API minimum is 600 s; the status still expires at the TTL.
	tok, err := c.Cluster.CreateToken(ctx, saNS, names.sa, max(grant.TTLSeconds, 600))
	if err != nil {
		return kube.AccessGrantStatus{}, err
	}

	recipient, err := seal.ParseRecipient(grant.RecipientKey)
	if err != nil {
		return kube.AccessGrantStatus{}, err
	}
	sealed, err := seal.Seal(recipient, []byte(tok.Token))
	if err != nil {
		return kube.AccessGrantStatus{}, err
	}
	sealedB64 := base64.StdEncoding.EncodeToString(sealed)

	return kube.AccessGrantStatus{
		Phase:             "Issued",
		GrantDigest:       grant.DigestHex(),
		Namespace:         ns,
		ServiceAccount:    grant.ServiceAccount,
		ServiceAccountUID: sa.Metadata.UID,
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Unix() + int64(grant.TTLSeconds),
		SealedToken:       &sealedB64,
	}, nil
}

// recordIssued records the grant id in the operator's issued-grant record
// before anything is created for it. It returns true when the grant id was
// already recorded: the grant was issued before and must not be issued again.
//
// The record is written with the ConfigMap's resourceVersion, so a conflict
// (someone else wrote first) or any other write error is returned to the
// caller: the grant stays unissued and is retried on the next reconcile.
func (c *Controller) recordIssued(ctx context.Context, grant *trust.Grant, now time.Time) (bool, error) {
	cms, ok := c.Cluster.(ConfigMapCluster)
	if !ok {
		return false, errors.New("controller: the cluster cannot store the issued-grant record")
	}
	ns, err := c.namespace()
	if err != nil {
		return false, err
	}
	cm, err := cms.GetConfigMap(ctx, ns, issuedConfigMapName)
	if err != nil {
		if !kube.IsNotFound(err) {
			return false, err
		}
		// The record does not exist yet: create it empty.
		cm = &kube.ConfigMap{
			APIVersion: "v1",
			Kind:       "ConfigMap",
			Metadata:   kube.ObjectMeta{Name: issuedConfigMapName, Namespace: ns},
			Data:       map[string]string{},
		}
		if err := cms.CreateConfigMap(ctx, cm); err != nil {
			return false, err
		}
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	if _, ok := cm.Data[grant.ID]; ok {
		return true, nil
	}
	// Drop the entries whose approval window has passed, then add this grant.
	// An entry that cannot be parsed is kept: forgetting it could allow a
	// replay of that grant.
	data := make(map[string]string, len(cm.Data)+1)
	for id, v := range cm.Data {
		if ts, perr := strconv.ParseInt(v, 10, 64); perr == nil && ts < now.Unix() {
			continue
		}
		data[id] = v
	}
	data[grant.ID] = strconv.FormatInt(grant.ApprovalExpiresAt, 10)
	cm.Data = data
	if err := cms.UpdateConfigMap(ctx, cm); err != nil {
		return false, err
	}
	return false, nil
}

// namespace returns the namespace the issued-grant record lives in: the
// operator's own namespace.
func (c *Controller) namespace() (string, error) {
	if c.Namespace != "" {
		return c.Namespace, nil
	}
	return kube.PodNamespace()
}

// expire deletes the objects in the order RoleBinding, Role, ServiceAccount,
// then patches the status to Expired with the sealed token cleared. The names and locations come only from the status subresource
// recorded at issue time (namespace, serviceAccount, serviceAccountUID); the
// spec is never read, so an edited spec cannot redirect the deletes. Only
// objects owned by this AccessGrant are deleted.
func (c *Controller) expire(ctx context.Context, g *kube.AccessGrant) error {
	id := g.Metadata.Name
	names, err := namesFromStatus(g.Status)
	if err != nil {
		c.Log(map[string]any{"event": "error", "grant": id, "error": "status incomplete"})
		return err
	}
	if g.Metadata.UID == "" {
		return errors.New("controller: AccessGrant has no uid")
	}
	if err := c.deleteOwnedRoleBinding(ctx, names, g.Metadata.UID); err != nil {
		return err
	}
	if err := c.deleteOwnedRole(ctx, names, g.Metadata.UID); err != nil {
		return err
	}
	// The operator may not read ServiceAccounts, so the ServiceAccount is
	// deleted on the UID recorded at issue time. Without one (a grant issued
	// before the UID was recorded) it is deleted by name: the identity
	// namespace holds only the operator's own ServiceAccounts, one per grant
	// id, and status.serviceAccount is written by the operator alone.
	if err := c.Cluster.DeleteServiceAccount(ctx, names.saNS, names.sa, g.Status.ServiceAccountUID); err != nil {
		if !kube.IsConflict(err) {
			return err
		}
		c.Log(map[string]any{"event": "skipped_foreign_object", "grant": id, "kind": "ServiceAccount", "namespace": names.saNS, "name": names.sa})
	}
	if err := c.Cluster.PatchAccessGrantStatus(ctx, id, kube.AccessGrantStatus{
		Phase:       "Expired",
		SealedToken: new(""),
	}); err != nil {
		return err
	}
	c.Log(map[string]any{"event": "expired", "grant": id})
	return nil
}

// rollback undoes a failed issue attempt: it deletes exactly the objects the
// attempt created (on the UIDs the API server assigned them), in the order
// RoleBinding, Role, ServiceAccount. An object the attempt did not create,
// whatever its name, is not touched: a create that failed because the name
// was taken must not turn into a delete of someone else's object.
func (c *Controller) rollback(ctx context.Context, names objectNames, made *created) error {
	if made.rb != nil {
		if err := c.Cluster.DeleteRoleBinding(ctx, names.ns, names.role, made.rb.UID); err != nil {
			return err
		}
	}
	if made.role != nil {
		if err := c.Cluster.DeleteRole(ctx, names.ns, names.role, made.role.UID); err != nil {
			return err
		}
	}
	if made.sa != nil {
		if err := c.Cluster.DeleteServiceAccount(ctx, names.saNS, names.sa, made.sa.UID); err != nil {
			return err
		}
	}
	return nil
}

// cleanupIssued removes what an earlier issue of the same grant id may have
// left behind (the status patch failed, so the grant never expired). The
// Role and RoleBinding are deleted only if this AccessGrant owns them; the
// ServiceAccount by name (see expire for why).
func (c *Controller) cleanupIssued(ctx context.Context, names objectNames, uid string) error {
	if err := c.deleteOwnedRoleBinding(ctx, names, uid); err != nil {
		return err
	}
	if err := c.deleteOwnedRole(ctx, names, uid); err != nil {
		return err
	}
	return c.Cluster.DeleteServiceAccount(ctx, names.saNS, names.sa, "")
}

// deleteOwnedRoleBinding deletes the grant's RoleBinding (current name, else
// the legacy name) if the AccessGrant uid owns it.
func (c *Controller) deleteOwnedRoleBinding(ctx context.Context, names objectNames, uid string) error {
	get := func(name string) (*kube.ObjectMeta, error) { return c.Cluster.GetRoleBinding(ctx, names.ns, name) }
	del := func(name, objUID string) error { return c.Cluster.DeleteRoleBinding(ctx, names.ns, name, objUID) }
	return c.deleteOwned(ctx, "RoleBinding", names, get, del, uid)
}

// deleteOwnedRole deletes the grant's Role (current name, else the legacy
// name) if the AccessGrant uid owns it.
func (c *Controller) deleteOwnedRole(ctx context.Context, names objectNames, uid string) error {
	get := func(name string) (*kube.ObjectMeta, error) { return c.Cluster.GetRole(ctx, names.ns, name) }
	del := func(name, objUID string) error { return c.Cluster.DeleteRole(ctx, names.ns, name, objUID) }
	return c.deleteOwned(ctx, "Role", names, get, del, uid)
}

// deleteOwned reads the object at the current name (falling back to the
// legacy name when there is none) and deletes it only when its
// ownerReferences name the AccessGrant uid, on the UID it was read with, so
// an object replaced in between is left alone. A foreign object at the name
// is logged and skipped: the grant's own object is gone either way.
func (c *Controller) deleteOwned(ctx context.Context, kind string, names objectNames,
	get func(name string) (*kube.ObjectMeta, error), del func(name, objUID string) error, uid string,
) error {
	name := names.role
	meta, err := get(name)
	if kube.IsNotFound(err) {
		name = names.sa // the legacy name: older operators named the Role after the ServiceAccount
		meta, err = get(name)
	}
	if err != nil {
		if kube.IsNotFound(err) {
			return nil
		}
		return err
	}
	if !ownedBy(meta, uid) {
		c.Log(map[string]any{"event": "skipped_foreign_object", "kind": kind, "namespace": names.ns, "name": name, "owner": uid})
		return nil
	}
	if err := del(name, meta.UID); err != nil {
		if kube.IsConflict(err) {
			c.Log(map[string]any{"event": "skipped_foreign_object", "kind": kind, "namespace": names.ns, "name": name, "owner": uid})
			return nil
		}
		return err
	}
	return nil
}

// ownedBy reports whether meta's ownerReferences include the AccessGrant
// uid. An empty uid owns nothing.
func ownedBy(meta *kube.ObjectMeta, uid string) bool {
	if uid == "" {
		return false
	}
	for _, ref := range meta.OwnerReferences {
		if ref.Kind == "AccessGrant" && ref.UID == uid {
			return true
		}
	}
	return false
}

// toAssertions converts kube assertions to passkey assertions (same fields).
func toAssertions(in []kube.Assertion) []passkey.Assertion {
	out := make([]passkey.Assertion, len(in))
	for i := range in {
		out[i] = passkey.Assertion(in[i])
	}
	return out
}

// rules converts grant rules to RBAC rules.
func rules(in []trust.Rule) []kube.RoleRule {
	out := make([]kube.RoleRule, len(in))
	for i := range in {
		out[i] = kube.RoleRule{
			APIGroups:     []string{in[i].APIGroup},
			Resources:     []string{in[i].Resource},
			Verbs:         in[i].Verbs,
			ResourceNames: in[i].Names,
		}
	}
	return out
}
