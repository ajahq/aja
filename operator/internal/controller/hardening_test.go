package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/ajahq/aja/operator/internal/kube"
	"github.com/ajahq/aja/operator/internal/trust"
)

// M2: the ServiceAccount the operator creates must not automount its token.
func TestIssuedServiceAccountDoesNotAutomountToken(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var sa *kube.ServiceAccount
	for _, c := range f.calls {
		if c.op == "createSA" {
			sa = c.sa
		}
	}
	if sa == nil {
		t.Fatalf("no ServiceAccount created: %v", ops(f))
	}
	if sa.Automount == nil || *sa.Automount {
		t.Fatalf("automountServiceAccountToken = %v, want explicit false", sa.Automount)
	}
}

// L4 (bloat guard): a grant that fails verification (here: no signatures, with
// an attacker-chosen far-future expiry) must never reach the issued-grant
// record, or anyone who can create AccessGrants could fill the record.
func TestUnsignedGrantIsNotRecorded(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Spec.Approvals = nil
	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.issued) != 0 {
		t.Fatalf("an unsigned grant was recorded: %v", f.issued)
	}
	if opIndex(f, "createSA") >= 0 {
		t.Fatal("an unsigned grant was issued")
	}
}

// M1 end to end: one signature on a grant that requires two is Rejected with
// not_enough_approvals and nothing is created or recorded.
func TestGrantQuorumEnforcedByController(t *testing.T) {
	a1, a2 := newApprover(t, "cred1"), newApprover(t, "cred2")
	cfg := newConfig(t, []approverKey{a1, a2}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	raw := decodeGrant(t, gr.Spec.Grant)
	raw.ApprovalsRequired = 2
	b := grantBytes(t, raw)
	gr.Spec.Grant = encodeB64(b)
	gr.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b)}

	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if opIndex(f, "createSA") >= 0 || len(f.issued) != 0 {
		t.Fatalf("issued on one signature: %v %v", ops(f), f.issued)
	}
	var patch *call
	for i := range f.calls {
		if f.calls[i].op == "patch" {
			patch = &f.calls[i]
		}
	}
	if patch == nil || patch.status.Reason != "not_enough_approvals" {
		t.Fatalf("patch = %+v", patch)
	}

	// Two signatures issue.
	gr.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b), signApprover(t, a2, b)}
	f2 := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f2, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if opIndex(f2, "createSA") < 0 {
		t.Fatalf("two signatures did not issue: %v", ops(f2))
	}
}

func decodeGrant(t *testing.T, b64 string) *trust.Grant {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	var g trust.Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return &g
}

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
