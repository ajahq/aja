package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/ajahq/aja/operator/internal/kube"
)

// Regression tests from a security review: object
// naming, rollback and ownership at expiry.

// A grant id with "-" instead of "_" ("req-ab12") used to pass Verify and
// then derive one name at issue and another at expiry, orphaning the
// objects. It is now rejected as bad_grant before anything is created.
func TestRegression_ReqHyphenIdRejected(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "req-ab12", "uid-1")
	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := f.grants[0].Status
	if st.Phase != "Rejected" || st.Reason != "bad_grant" {
		t.Fatalf("status = %+v, want Rejected/bad_grant", st)
	}
	for _, cl := range f.calls {
		if cl.op != "patch" {
			t.Fatalf("unexpected call %+v for a malformed id", cl)
		}
	}
}

// The id "req_operator" used to name the grant's objects "aja-operator",
// the operator's own Role/RoleBinding in every ceiling namespace, and a
// failed issue rolled back by deleting them. The Role/RoleBinding now take
// the "ajag-" prefix and a rollback deletes only what the attempt created.
func TestRegression_OperatorNameNeverTouched(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "req_operator", "uid-1")
	f := &fake{grants: []kube.AccessGrant{gr}, failCreateRole: true}
	// the operator's own RoleBinding in the ceiling namespace
	f.seed("RoleBinding", "aja-lab", "aja-operator", "")
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, cl := range f.calls {
		if cl.name == "aja-operator" && cl.op != "createSA" && cl.op != "deleteSA" {
			t.Fatalf("call on the operator's own object: %+v", cl)
		}
	}
	if !f.has("RoleBinding", "aja-lab", "aja-operator") {
		t.Fatal("the operator's own RoleBinding was deleted")
	}
	if f.grants[0].Status.Reason != "issue_failed" {
		t.Fatalf("status = %+v", f.grants[0].Status)
	}
}

// Grant A (req_ab12) is Issued; a second signed grant with id "ab12" used
// to map to the same object names, conflict on create and roll back A's
// live objects. The id shape now rejects "ab12" outright and A is untouched.
func TestRegression_CollidingIdRejected(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	grA, _ := validGrant(t, a1, "req_ab12", "uid-a")
	f := &fake{grants: []kube.AccessGrant{grA}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.grants[0].Status.Phase != "Issued" {
		t.Fatalf("A phase = %q", f.grants[0].Status.Phase)
	}
	grB, _ := validGrant(t, a1, "ab12", "uid-b")
	f.grants = append(f.grants, grB)
	f.calls = nil
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, cl := range f.calls {
		if cl.op == "deleteSA" || cl.op == "deleteRole" || cl.op == "deleteRB" {
			t.Fatalf("B deleted %+v while A is Issued", cl)
		}
	}
	if !f.has("ServiceAccount", "aja-identities", "aja-ab12") {
		t.Fatal("A's ServiceAccount was deleted by B")
	}
	if f.grants[0].Status.Phase != "Issued" || f.grants[1].Status.Reason != "bad_grant" {
		t.Fatalf("A=%q B=%q/%q", f.grants[0].Status.Phase, f.grants[1].Status.Phase, f.grants[1].Status.Reason)
	}
}

// A create that fails because the name is taken (someone else's object)
// must not roll back by deleting that object: nothing was created, nothing
// is deleted.
func TestRegression_RollbackDeletesOnlyCreated(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	f := &fake{grants: []kube.AccessGrant{gr}}
	f.seed("ServiceAccount", "aja-identities", "aja-ab12", "someone-else")
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, cl := range f.calls {
		if cl.op == "deleteSA" || cl.op == "deleteRole" || cl.op == "deleteRB" {
			t.Fatalf("rollback deleted %+v, which this attempt did not create", cl)
		}
	}
	if !f.has("ServiceAccount", "aja-identities", "aja-ab12") {
		t.Fatal("the foreign ServiceAccount was deleted")
	}
	if f.grants[0].Status.Reason != "issue_failed" {
		t.Fatalf("status = %+v", f.grants[0].Status)
	}
}

// Expiry deletes only Roles and RoleBindings owned by this AccessGrant: a
// foreign object at the derived name is left alone (and logged), and the
// grant still expires.
func TestRegression_ExpiryLeavesForeignObjects(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Status = kube.AccessGrantStatus{
		Phase:          "Issued",
		Namespace:      "aja-lab",
		ExpiresAt:      testNow.Unix() - 1,
		ServiceAccount: "aja-identities/aja-ab12",
	}
	f := &fake{grants: []kube.AccessGrant{gr}}
	f.seed("ServiceAccount", "aja-identities", "aja-ab12", "uid-1")
	f.seed("Role", "aja-lab", "ajag-ab12", "other-grant-uid")
	f.seed("RoleBinding", "aja-lab", "ajag-ab12", "")
	var skipped int
	c := newController(f, cfg, testNow)
	c.Log = func(ev map[string]any) {
		if ev["event"] == "skipped_foreign_object" {
			skipped++
		}
	}
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.has("Role", "aja-lab", "ajag-ab12") || !f.has("RoleBinding", "aja-lab", "ajag-ab12") {
		t.Fatal("a foreign Role or RoleBinding was deleted")
	}
	if f.has("ServiceAccount", "aja-identities", "aja-ab12") {
		t.Fatal("the grant's own ServiceAccount was not deleted")
	}
	if skipped != 2 {
		t.Fatalf("skipped_foreign_object events = %d, want 2", skipped)
	}
	if f.grants[0].Status.Phase != "Expired" {
		t.Fatalf("phase = %q, want Expired", f.grants[0].Status.Phase)
	}
}

// A grant issued by an older operator has its Role and RoleBinding under
// the ServiceAccount's name ("aja-<suffix>"). Expiry still finds and deletes
// them (when this grant owns them).
func TestRegression_ExpiryHandlesLegacyPrefix(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Status = kube.AccessGrantStatus{
		Phase:          "Issued",
		Namespace:      "aja-lab",
		ExpiresAt:      testNow.Unix() - 1,
		ServiceAccount: "aja-identities/aja-ab12",
	}
	f := &fake{grants: []kube.AccessGrant{gr}}
	f.seed("ServiceAccount", "aja-identities", "aja-ab12", "uid-1")
	f.seed("Role", "aja-lab", "aja-ab12", "uid-1")
	f.seed("RoleBinding", "aja-lab", "aja-ab12", "uid-1")
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.objects) != 0 {
		t.Fatalf("objects left behind: %v", f.objects)
	}
	if f.grants[0].Status.Phase != "Expired" {
		t.Fatalf("phase = %q, want Expired", f.grants[0].Status.Phase)
	}
}

// Expiry takes the object names from the status recorded at issue time,
// never from metadata.name.
func TestRegression_ExpiryUsesStatusNames(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Metadata.Name = "req-zzzz" // not what the status says
	gr.Status = kube.AccessGrantStatus{
		Phase:          "Issued",
		Namespace:      "aja-lab",
		ExpiresAt:      testNow.Unix() - 1,
		ServiceAccount: "aja-identities/aja-ab12",
	}
	f := &fake{grants: []kube.AccessGrant{gr}}
	seedGrantObjects(f, "ab12", "uid-1")
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, cl := range f.calls {
		if cl.op != "patch" && cl.name != "ajag-ab12" && cl.name != "aja-ab12" {
			t.Fatalf("call on a name derived from metadata.name: %+v", cl)
		}
	}
	if len(f.objects) != 0 {
		t.Fatalf("objects left behind: %v", f.objects)
	}
}

// A status without a usable serviceAccount (no "aja-" name) deletes nothing.
func TestRegression_ExpiryBadStatusNameFailsClosed(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Status = kube.AccessGrantStatus{
		Phase:          "Issued",
		Namespace:      "aja-lab",
		ExpiresAt:      testNow.Unix() - 1,
		ServiceAccount: "aja-identities/operator",
	}
	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err == nil {
		t.Fatal("expected an error for a status naming no grant ServiceAccount")
	}
	if len(f.calls) != 0 {
		t.Fatalf("calls = %+v, want none", f.calls)
	}
}

// listErrFake fails every list.
type listErrFake struct {
	*fake
	err error
}

func (f *listErrFake) ListAccessGrants(ctx context.Context) ([]kube.AccessGrant, error) {
	return nil, f.err
}

// A failed list is reported as a ListError (the tick did nothing), unlike a
// single grant's failure.
func TestRegression_ListFailureIsListError(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	boom := errors.New("boom: list failed")
	f := &fake{}
	c := newController(f, cfg, testNow)
	c.Cluster = &listErrFake{fake: f, err: boom}
	err := c.ReconcileAll(context.Background())
	var le *ListError
	if !errors.As(err, &le) || !errors.Is(err, boom) {
		t.Fatalf("err = %v, want a ListError wrapping the cause", err)
	}

	// One grant failing (status patch) is not a ListError.
	gr, _ := validGrant(t, a1, "", "uid-1")
	f2 := &fake{grants: []kube.AccessGrant{gr}, patchErr: errors.New("boom: patch")}
	c2 := newController(f2, cfg, testNow)
	err = c2.ReconcileAll(context.Background())
	if err == nil || errors.As(err, &le) {
		t.Fatalf("err = %v, want a plain grant error", err)
	}
}
