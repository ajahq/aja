package controller

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/operator/internal/kube"
	"github.com/ajahq/aja/operator/internal/passkey/softkey"
	"github.com/ajahq/aja/operator/internal/seal"
	"github.com/ajahq/aja/operator/internal/trust"
	"golang.org/x/crypto/curve25519"
)

const (
	testOrigin = "https://aja.example.com"
	testRPID   = "aja.example.com"
)

var testNow = time.Unix(1700000500, 0)

// approverKey is one generated ES256 approver.
type approverKey struct {
	credentialID string
	spki         string
	key          *ecdsa.PrivateKey
}

func newApprover(t *testing.T, credentialID string) approverKey {
	t.Helper()
	spki, key, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	return approverKey{credentialID: credentialID, spki: spki, key: key}
}

// grantDoc builds a grant document within the ceiling.
func grantDoc() *trust.Grant {
	return &trust.Grant{
		Version:        "aja/k8s-grant/4",
		ID:             "req_ab12",
		Agent:          "agent-1",
		Cluster:        "prod",
		APIServer:      "https://api.example.com",
		Namespace:      "aja-lab",
		ServiceAccount: "aja-identities/aja-ab12",
		RBACRules: []trust.Rule{
			{APIGroup: "", Resource: "pods", Verbs: []string{"get", "list"}, Names: []string{"web-0"}},
			{APIGroup: "apps", Resource: "deployments", Verbs: []string{"get"}, Names: []string{"web"}},
		},
		TTLSeconds:        300,
		Reason:            "debug pods",
		CreatedAt:         1700000000,
		ApprovalExpiresAt: 1700001000,
		PolicyVersion:     1,
		Rules:             []string{"lab-pods"},
		Decision:          "approve",
		RecipientKey:      "", // set by caller
		ApprovalsRequired: 1,
	}
}

func grantBytes(t *testing.T, g *trust.Grant) []byte {
	t.Helper()
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signApprover(t *testing.T, a approverKey, grantBytes []byte) kube.Assertion {
	t.Helper()
	digest := sha256.Sum256(grantBytes)
	r := softkey.Assert(a.key, a.spki, -7, a.credentialID, digest[:], testOrigin, testRPID, 0x05)
	return kube.Assertion{
		CredentialID:      r.CredentialID,
		ClientDataJSON:    r.ClientDataJSON,
		AuthenticatorData: r.AuthenticatorData,
		Signature:         r.Signature,
	}
}

// newAgent returns a recipient keypair and the base64 public key for the doc.
func newAgent(t *testing.T) (agent, string) {
	t.Helper()
	priv := new([32]byte)
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	pubBytes, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	pub := new([32]byte)
	copy(pub[:], pubBytes)
	return agent{pub: pub, priv: priv}, base64.StdEncoding.EncodeToString(pubBytes)
}

type agent struct {
	pub  *[32]byte
	priv *[32]byte
}

// validGrant returns a grant object and the agent keypair used to seal it.
func validGrant(t *testing.T, a approverKey, id, uid string) (kube.AccessGrant, agent) {
	t.Helper()
	ag, recKey := newAgent(t)
	g := grantDoc()
	if id != "" {
		g.ID = id
		g.ServiceAccount = "aja-identities/aja-" + trimReq(id)
	}
	g.RecipientKey = recKey
	b := grantBytes(t, g)
	return kube.AccessGrant{
		APIVersion: "aja.dev/v1alpha1",
		Kind:       "AccessGrant",
		// metadata.name is the grant id with "_" replaced by "-".
		Metadata: kube.ObjectMeta{Name: strings.ReplaceAll(g.ID, "_", "-"), UID: uid},
		Spec: kube.AccessGrantSpec{
			Grant:     base64.StdEncoding.EncodeToString(b),
			Approvals: []kube.Assertion{signApprover(t, a, b)},
		},
	}, ag
}

func trimReq(id string) string {
	if bytes.HasPrefix([]byte(id), []byte("req_")) {
		return id[len("req_"):]
	}
	return id
}

func newConfig(t *testing.T, approvers []approverKey, required int) *trust.Config {
	t.Helper()
	cfg := &trust.Config{
		Cluster:           "prod",
		APIServer:         "https://api.example.com",
		RPID:              testRPID,
		Origin:            testOrigin,
		IdentityNamespace: "aja-identities",
		RequiredApprovals: required,
		MaxTTLSeconds:     3600,
		Namespaces: map[string]map[string][]string{
			"aja-lab": {
				"pods":             {"get", "list", "delete"},
				"pods/log":         {"get"},
				"deployments.apps": {"get", "list", "patch"},
			},
		},
	}
	for _, a := range approvers {
		cfg.Approvers = append(cfg.Approvers, trust.Approver{
			Name:          "approver-" + a.credentialID,
			CredentialID:  a.credentialID,
			PublicKeySPKI: a.spki,
			Alg:           -7,
		})
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config should be valid: %v", err)
	}
	return cfg
}

// ---- fake Cluster ----

type call struct {
	op string // createSA, createRole, createRB, createToken, getRB, deleteRB, getRole, deleteRole, deleteSA, patch, getCM, createCM, updateCM
	// fields relevant to the op
	namespace  string
	name       string
	uid        string // delete precondition
	sa         *kube.ServiceAccount
	role       *kube.Role
	rb         *kube.RoleBinding
	expiration int
	status     kube.AccessGrantStatus
}

type fake struct {
	grants []kube.AccessGrant
	calls  []call

	// objects is the store of created ServiceAccounts, Roles and
	// RoleBindings by kind/namespace/name, the way the API server keeps
	// them: Create* assigns a UID and records the ownerReferences, Get*
	// reads them back (404 when absent) and Delete* honours a UID
	// precondition (409 on mismatch).
	objects map[string]kube.ObjectMeta
	nextUID int

	failCreateRole bool
	// patchErr makes the status patch fail (e.g. the API server was
	// unreachable after the objects were created).
	patchErr error

	// issued is the operator's issued-grant record: nil until the record
	// exists (the API server then answers 404).
	issued   map[string]string
	issuedRV string
	// createErr and updateErr make the ConfigMap calls fail.
	createErr error
	updateErr error
}

func (f *fake) ListAccessGrants(ctx context.Context) ([]kube.AccessGrant, error) {
	out := make([]kube.AccessGrant, len(f.grants))
	for i := range f.grants {
		b, _ := json.Marshal(f.grants[i])
		if err := json.Unmarshal(b, &out[i]); err != nil {
			panic(err)
		}
	}
	return out, nil
}

func (f *fake) PatchAccessGrantStatus(ctx context.Context, name string, status kube.AccessGrantStatus) error {
	f.calls = append(f.calls, call{op: "patch", name: name, status: status})
	if f.patchErr != nil {
		return f.patchErr
	}
	// Apply the patch to the stored grant, the way the API server does.
	for i := range f.grants {
		if f.grants[i].Metadata.Name == name {
			f.grants[i].Status = status
		}
	}
	return nil
}

// objKey is the store key of an object.
func objKey(kind, namespace, name string) string { return kind + "/" + namespace + "/" + name }

// store records a created object: it assigns a UID (written back into meta,
// as the API server does) and remembers the metadata. An existing name is a
// 409 conflict.
func (f *fake) store(kind string, meta *kube.ObjectMeta) error {
	key := objKey(kind, meta.Namespace, meta.Name)
	if f.objects == nil {
		f.objects = map[string]kube.ObjectMeta{}
	}
	if _, ok := f.objects[key]; ok {
		return &kube.RequestError{Status: http.StatusConflict, Message: kind + " " + meta.Name + " already exists"}
	}
	f.nextUID++
	meta.UID = "obj-uid-" + strconv.Itoa(f.nextUID)
	f.objects[key] = *meta
	return nil
}

// seed puts an object in the store, owned by the AccessGrant ownerUID ("" for
// no owner), as if created earlier; it returns the object's UID.
func (f *fake) seed(kind, namespace, name, ownerUID string) string {
	meta := kube.ObjectMeta{Name: name, Namespace: namespace}
	if ownerUID != "" {
		meta.OwnerReferences = []kube.OwnerReference{{APIVersion: "aja.dev/v1alpha1", Kind: "AccessGrant", UID: ownerUID}}
	}
	if err := f.store(kind, &meta); err != nil {
		panic(err)
	}
	return meta.UID
}

// has reports whether the object is in the store.
func (f *fake) has(kind, namespace, name string) bool {
	_, ok := f.objects[objKey(kind, namespace, name)]
	return ok
}

func (f *fake) get(kind, namespace, name string) (*kube.ObjectMeta, error) {
	meta, ok := f.objects[objKey(kind, namespace, name)]
	if !ok {
		return nil, &kube.RequestError{Status: http.StatusNotFound, Message: kind + " " + name + " not found"}
	}
	return &meta, nil
}

// remove deletes the object; 404 counts as success and a UID precondition
// that does not hold is a 409.
func (f *fake) remove(kind, namespace, name, uid string) error {
	key := objKey(kind, namespace, name)
	meta, ok := f.objects[key]
	if !ok {
		return nil
	}
	if uid != "" && meta.UID != uid {
		return &kube.RequestError{Status: http.StatusConflict, Message: "Precondition failed: UID in precondition: " + uid + ", UID in object meta: " + meta.UID}
	}
	delete(f.objects, key)
	return nil
}

func (f *fake) CreateServiceAccount(ctx context.Context, sa *kube.ServiceAccount) error {
	f.calls = append(f.calls, call{op: "createSA", namespace: sa.Metadata.Namespace, name: sa.Metadata.Name, sa: sa})
	return f.store("ServiceAccount", &sa.Metadata)
}

func (f *fake) DeleteServiceAccount(ctx context.Context, namespace, name, uid string) error {
	f.calls = append(f.calls, call{op: "deleteSA", namespace: namespace, name: name, uid: uid})
	return f.remove("ServiceAccount", namespace, name, uid)
}

func (f *fake) CreateRole(ctx context.Context, role *kube.Role) error {
	if f.failCreateRole {
		return errors.New("boom: role create failed")
	}
	f.calls = append(f.calls, call{op: "createRole", namespace: role.Metadata.Namespace, name: role.Metadata.Name, role: role})
	return f.store("Role", &role.Metadata)
}

func (f *fake) GetRole(ctx context.Context, namespace, name string) (*kube.ObjectMeta, error) {
	f.calls = append(f.calls, call{op: "getRole", namespace: namespace, name: name})
	return f.get("Role", namespace, name)
}

func (f *fake) DeleteRole(ctx context.Context, namespace, name, uid string) error {
	f.calls = append(f.calls, call{op: "deleteRole", namespace: namespace, name: name, uid: uid})
	return f.remove("Role", namespace, name, uid)
}

func (f *fake) CreateRoleBinding(ctx context.Context, rb *kube.RoleBinding) error {
	f.calls = append(f.calls, call{op: "createRB", namespace: rb.Metadata.Namespace, name: rb.Metadata.Name, rb: rb})
	return f.store("RoleBinding", &rb.Metadata)
}

func (f *fake) GetRoleBinding(ctx context.Context, namespace, name string) (*kube.ObjectMeta, error) {
	f.calls = append(f.calls, call{op: "getRB", namespace: namespace, name: name})
	return f.get("RoleBinding", namespace, name)
}

func (f *fake) DeleteRoleBinding(ctx context.Context, namespace, name, uid string) error {
	f.calls = append(f.calls, call{op: "deleteRB", namespace: namespace, name: name, uid: uid})
	return f.remove("RoleBinding", namespace, name, uid)
}

func (f *fake) CreateToken(ctx context.Context, namespace, name string, expirationSeconds int) (*kube.TokenRequestStatus, error) {
	f.calls = append(f.calls, call{op: "createToken", namespace: namespace, name: name, expiration: expirationSeconds})
	return &kube.TokenRequestStatus{Token: "fake-token"}, nil
}

// GetConfigMap reads the issued-grant record: 404 when it does not exist yet.
func (f *fake) GetConfigMap(ctx context.Context, namespace, name string) (*kube.ConfigMap, error) {
	f.calls = append(f.calls, call{op: "getCM", namespace: namespace, name: name})
	if f.issued == nil {
		return nil, &kube.RequestError{Status: http.StatusNotFound, Message: `configmaps "` + name + `" not found`}
	}
	return &kube.ConfigMap{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Metadata:   kube.ObjectMeta{Name: name, Namespace: namespace, ResourceVersion: f.issuedRV},
		Data:       copyData(f.issued),
	}, nil
}

// CreateConfigMap creates the issued-grant record.
func (f *fake) CreateConfigMap(ctx context.Context, cm *kube.ConfigMap) error {
	f.calls = append(f.calls, call{op: "createCM", namespace: cm.Metadata.Namespace, name: cm.Metadata.Name})
	if f.createErr != nil {
		return f.createErr
	}
	f.issued = copyData(cm.Data)
	f.issuedRV = "1"
	cm.Metadata.ResourceVersion = f.issuedRV
	return nil
}

// UpdateConfigMap writes the issued-grant record.
func (f *fake) UpdateConfigMap(ctx context.Context, cm *kube.ConfigMap) error {
	f.calls = append(f.calls, call{op: "updateCM", namespace: cm.Metadata.Namespace, name: cm.Metadata.Name})
	if f.updateErr != nil {
		return f.updateErr
	}
	f.issued = copyData(cm.Data)
	f.issuedRV = "2"
	cm.Metadata.ResourceVersion = f.issuedRV
	return nil
}

// copyData copies a ConfigMap data map.
func copyData(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func ops(f *fake) []string {
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.op
	}
	return out
}

// opIndex returns the position of the first call with the given op, or -1.
func opIndex(f *fake, op string) int {
	for i, c := range f.calls {
		if c.op == op {
			return i
		}
	}
	return -1
}

// newController wires up a Controller with the fake, config and now.
func newController(f *fake, cfg *trust.Config, now time.Time) *Controller {
	return &Controller{
		Cluster:   f,
		Trust:     func() *trust.Config { return cfg },
		Now:       func() time.Time { return now },
		Log:       func(ev map[string]any) {},
		Namespace: "aja-operator",
	}
}

// ---- tests ----

func TestIssueValidGrant(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, ag := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Objects created with the right names, namespaces, in the right order.
	// The grant id is recorded in the issued-grant record before anything is
	// created.
	wantOps := []string{"getCM", "createCM", "updateCM", "createSA", "createRole", "createRB", "createToken", "patch"}
	if got := ops(f); !reflect.DeepEqual(got, wantOps) {
		t.Fatalf("ops = %v, want %v", got, wantOps)
	}

	saCall := f.calls[3]
	if saCall.sa.Metadata.Name != "aja-ab12" || saCall.sa.Metadata.Namespace != "aja-identities" {
		t.Fatalf("serviceaccount = %+v", saCall.sa.Metadata)
	}

	// The Role and RoleBinding take their own prefix: no grant id can name
	// them "aja-operator", the operator's own Role and RoleBinding.
	roleCall := f.calls[4]
	if roleCall.role.Metadata.Name != "ajag-ab12" || roleCall.role.Metadata.Namespace != "aja-lab" {
		t.Fatalf("role = %+v", roleCall.role.Metadata)
	}

	rbCall := f.calls[5]
	if rbCall.rb.Metadata.Name != "ajag-ab12" || rbCall.rb.Metadata.Namespace != "aja-lab" || rbCall.rb.RoleRef.Name != "ajag-ab12" {
		t.Fatalf("rolebinding = %+v roleRef %+v", rbCall.rb.Metadata, rbCall.rb.RoleRef)
	}
	// rolebinding subject points at the serviceaccount
	if len(rbCall.rb.Subjects) != 1 || rbCall.rb.Subjects[0].Name != "aja-ab12" || rbCall.rb.Subjects[0].Namespace != "aja-identities" || rbCall.rb.Subjects[0].Kind != "ServiceAccount" {
		t.Fatalf("rolebinding subjects = %+v", rbCall.rb.Subjects)
	}

	// labels and owner refs on all three objects
	for _, c := range f.calls[3:6] {
		var meta kube.ObjectMeta
		switch c.op {
		case "createSA":
			meta = c.sa.Metadata
		case "createRole":
			meta = c.role.Metadata
		case "createRB":
			meta = c.rb.Metadata
		}
		if meta.Labels["aja.dev/grant"] != "req-ab12" {
			t.Fatalf("%s labels = %v", c.op, meta.Labels)
		}
		if len(meta.OwnerReferences) != 1 {
			t.Fatalf("%s owner refs = %v", c.op, meta.OwnerReferences)
		}
		or := meta.OwnerReferences[0]
		if or.APIVersion != "aja.dev/v1alpha1" || or.Kind != "AccessGrant" || or.Name != "req-ab12" || or.UID != "uid-1" || or.Controller == nil || *or.Controller != true {
			t.Fatalf("%s owner ref = %+v", c.op, or)
		}
	}

	// role rules match the grant rules
	wantRules := []kube.RoleRule{
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list"}, ResourceNames: []string{"web-0"}},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"get"}, ResourceNames: []string{"web"}},
	}
	if !reflect.DeepEqual(f.calls[4].role.Rules, wantRules) {
		t.Fatalf("role rules = %+v, want %+v", f.calls[4].role.Rules, wantRules)
	}

	// token expiration = max(600, ttl=300) = 600
	if f.calls[6].expiration != 600 {
		t.Fatalf("token expiration = %d, want 600", f.calls[6].expiration)
	}

	// status Issued
	patch := f.calls[7].status
	if patch.Phase != "Issued" {
		t.Fatalf("status phase = %q, want Issued", patch.Phase)
	}
	if patch.ServiceAccount != "aja-identities/aja-ab12" {
		t.Fatalf("status serviceAccount = %q", patch.ServiceAccount)
	}
	if patch.IssuedAt != testNow.Unix() {
		t.Fatalf("issuedAt = %d, want %d", patch.IssuedAt, testNow.Unix())
	}
	if patch.ExpiresAt != testNow.Unix()+300 {
		t.Fatalf("expiresAt = %d, want %d", patch.ExpiresAt, testNow.Unix()+300)
	}
	raw, _ := base64.StdEncoding.DecodeString(gr.Spec.Grant)
	wantDigest := sha256.Sum256(raw)
	if patch.GrantDigest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("grantDigest = %q", patch.GrantDigest)
	}

	// the sealed token opens with the agent's private key to exactly the fake token
	if patch.SealedToken == nil {
		t.Fatal("sealedToken is nil")
	}
	sealed, err := base64.StdEncoding.DecodeString(*patch.SealedToken)
	if err != nil {
		t.Fatalf("sealedToken not base64: %v", err)
	}
	got, ok := seal.Open(ag.pub, ag.priv, sealed)
	if !ok {
		t.Fatal("sealed token did not open with the agent's private key")
	}
	if string(got) != "fake-token" {
		t.Fatalf("sealed token = %q, want %q", got, "fake-token")
	}
}

func TestInvalidGrantRejected(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	// make the grant invalid: flip the decision to something not "approve"
	raw, _ := base64.StdEncoding.DecodeString(gr.Spec.Grant)
	var g trust.Grant
	_ = json.Unmarshal(raw, &g)
	g.Decision = "pre-approved"
	b2, _ := json.Marshal(&g)
	gr.Spec.Grant = base64.StdEncoding.EncodeToString(b2)
	// re-sign so it passes the signature check, but fails the decision check first
	gr.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b2)}

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// nothing was created
	for _, c2 := range f.calls {
		if c2.op != "patch" {
			t.Fatalf("unexpected call %q for a rejected grant: %+v", c2.op, c2)
		}
	}
	patch := f.calls[0].status
	if patch.Phase != "Rejected" {
		t.Fatalf("status phase = %q, want Rejected", patch.Phase)
	}
	if patch.Reason != "not_human_decision" {
		t.Fatalf("reason = %q, want not_human_decision", patch.Reason)
	}
}

func TestRoleCreateFailureRollsBack(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}, failCreateRole: true}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// SA was created, Role create failed (not recorded by the fake); only
	// what was created (the SA) is deleted (rollback), then the status is
	// patched.
	wantOps := []string{"getCM", "createCM", "updateCM", "createSA", "deleteSA", "patch"}
	if got := ops(f); !reflect.DeepEqual(got, wantOps) {
		t.Fatalf("ops = %v, want %v", got, wantOps)
	}
	patch := f.calls[len(f.calls)-1].status
	if patch.Phase != "Rejected" {
		t.Fatalf("status phase = %q, want Rejected", patch.Phase)
	}
	if patch.Reason != "issue_failed" {
		t.Fatalf("reason = %q, want issue_failed", patch.Reason)
	}
	// The grant id stays recorded: a grant that failed to issue is not
	// retried (fail closed).
	if f.issued["req_ab12"] == "" {
		t.Fatalf("the grant id was not recorded: %v", f.issued)
	}
}

func TestExpiryDeletesInOrderAndClearsSealed(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	// mark it Issued and expired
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

	// Each Role/RoleBinding is read first (ownership) and deleted on the UID
	// it was read with.
	wantOps := []string{"getRB", "deleteRB", "getRole", "deleteRole", "deleteSA", "patch"}
	if got := ops(f); !reflect.DeepEqual(got, wantOps) {
		t.Fatalf("ops = %v, want %v", got, wantOps)
	}
	// deletion order with the right namespaces
	if f.calls[1].op != "deleteRB" || f.calls[1].namespace != "aja-lab" || f.calls[1].name != "ajag-ab12" || f.calls[1].uid == "" {
		t.Fatalf("deleteRB = %+v", f.calls[1])
	}
	if f.calls[3].op != "deleteRole" || f.calls[3].namespace != "aja-lab" || f.calls[3].name != "ajag-ab12" || f.calls[3].uid == "" {
		t.Fatalf("deleteRole = %+v", f.calls[3])
	}
	if f.calls[4].op != "deleteSA" || f.calls[4].namespace != "aja-identities" || f.calls[4].name != "aja-ab12" {
		t.Fatalf("deleteSA = %+v", f.calls[4])
	}
	if len(f.objects) != 0 {
		t.Fatalf("objects left behind: %v", f.objects)
	}
	patch := f.calls[5].status
	if patch.Phase != "Expired" {
		t.Fatalf("status phase = %q, want Expired", patch.Phase)
	}
	if patch.SealedToken == nil || *patch.SealedToken != "" {
		t.Fatalf("sealedToken = %v, want cleared (empty string)", patch.SealedToken)
	}
}

func TestExpiryIgnoresEditedSpec(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Status = kube.AccessGrantStatus{
		Phase:          "Issued",
		Namespace:      "aja-lab",
		ExpiresAt:      testNow.Unix() - 1,
		ServiceAccount: "aja-identities/aja-ab12",
	}
	// edit the spec to a different namespace: expiry must still use the
	// namespaces recorded in the status, never the spec
	raw, _ := base64.StdEncoding.DecodeString(gr.Spec.Grant)
	var g trust.Grant
	_ = json.Unmarshal(raw, &g)
	g.Namespace = "aja-other"
	b2, _ := json.Marshal(&g)
	gr.Spec.Grant = base64.StdEncoding.EncodeToString(b2)

	f := &fake{grants: []kube.AccessGrant{gr}}
	seedGrantObjects(f, "ab12", "uid-1")
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.calls[1].op != "deleteRB" || f.calls[1].namespace != "aja-lab" {
		t.Fatalf("deleteRB = %+v, want namespace from status", f.calls[1])
	}
	if f.calls[3].op != "deleteRole" || f.calls[3].namespace != "aja-lab" {
		t.Fatalf("deleteRole = %+v, want namespace from status", f.calls[3])
	}
	if f.calls[4].op != "deleteSA" || f.calls[4].namespace != "aja-identities" {
		t.Fatalf("deleteSA = %+v, want namespace from status", f.calls[4])
	}
	for _, cl := range f.calls {
		if cl.namespace == "aja-other" {
			t.Fatalf("call in the edited namespace: %+v", cl)
		}
	}
}

// seedGrantObjects puts the three objects of an issued grant (id suffix
// suffix, owned by the AccessGrant uid) in the fake, as issue would have
// created them.
func seedGrantObjects(f *fake, suffix, uid string) {
	f.seed("ServiceAccount", "aja-identities", "aja-"+suffix, uid)
	f.seed("Role", "aja-lab", "ajag-"+suffix, uid)
	f.seed("RoleBinding", "aja-lab", "ajag-"+suffix, uid)
}

func TestExpiryIncompleteStatusFailsClosed(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	// status missing the namespace: nothing may be deleted
	gr.Status = kube.AccessGrantStatus{
		Phase:          "Issued",
		ExpiresAt:      testNow.Unix() - 1,
		ServiceAccount: "aja-identities/aja-ab12",
	}
	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	err := c.ReconcileAll(context.Background())
	if err == nil {
		t.Fatal("expected an error for an incomplete status")
	}
	if len(f.calls) != 0 {
		t.Fatalf("calls = %+v, want none", f.calls)
	}
}

func TestRejectedRecordsGrantDigest(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	// make the grant invalid: flip the decision to something not "approve"
	raw, _ := base64.StdEncoding.DecodeString(gr.Spec.Grant)
	var g trust.Grant
	_ = json.Unmarshal(raw, &g)
	g.Decision = "pre-approved"
	b2, _ := json.Marshal(&g)
	gr.Spec.Grant = base64.StdEncoding.EncodeToString(b2)
	gr.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b2)}

	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	patch := f.calls[0].status
	if patch.Phase != "Rejected" {
		t.Fatalf("status phase = %q, want Rejected", patch.Phase)
	}
	wantDigest := sha256.Sum256(b2)
	if patch.GrantDigest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("grantDigest = %q, want %q", patch.GrantDigest, hex.EncodeToString(wantDigest[:]))
	}
}

func TestRejectedBadBase64HasNoDigest(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	// the base64 itself is bad
	gr.Spec.Grant = "not-valid-base64!!!"

	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	patch := f.calls[0].status
	if patch.Phase != "Rejected" {
		t.Fatalf("status phase = %q, want Rejected", patch.Phase)
	}
	if patch.Reason != "bad_grant" {
		t.Fatalf("reason = %q, want bad_grant", patch.Reason)
	}
	if patch.GrantDigest != "" {
		t.Fatalf("grantDigest = %q, want empty for bad base64", patch.GrantDigest)
	}
}

func TestRejectedAndExpiredNeverTouched(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	gr.Status = kube.AccessGrantStatus{Phase: "Rejected", Reason: "x"}
	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("rejected grant was touched: %+v", f.calls)
	}

	gr2, _ := validGrant(t, a1, "", "uid-2")
	gr2.Status = kube.AccessGrantStatus{Phase: "Expired"}
	f2 := &fake{grants: []kube.AccessGrant{gr2}}
	if err := newController(f2, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f2.calls) != 0 {
		t.Fatalf("expired grant was touched: %+v", f2.calls)
	}
}

func TestOneBadDoesNotStopGood(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)

	good, _ := validGrant(t, a1, "", "uid-1")

	bad, _ := validGrant(t, a1, "", "uid-2")
	// make bad fail verification (flip the version)
	raw, _ := base64.StdEncoding.DecodeString(bad.Spec.Grant)
	var g trust.Grant
	_ = json.Unmarshal(raw, &g)
	g.Version = "aja/k8s-grant/2"
	b2, _ := json.Marshal(&g)
	bad.Spec.Grant = base64.StdEncoding.EncodeToString(b2)
	bad.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b2)}

	f := &fake{grants: []kube.AccessGrant{bad, good}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// the good grant must still have been issued: find a createSA + patch Issued
	var sawIssued, sawRejected bool
	for _, c := range f.calls {
		if c.op == "createSA" {
			sawIssued = true
		}
		if c.op == "patch" && c.status.Phase == "Issued" {
			sawIssued = true
		}
		if c.op == "patch" && c.status.Phase == "Rejected" {
			sawRejected = true
		}
	}
	if !sawIssued {
		t.Fatalf("good grant was not issued; calls = %+v", f.calls)
	}
	if !sawRejected {
		t.Fatalf("bad grant was not rejected; calls = %+v", f.calls)
	}
}

// TestIssueThenExpirySameNames issues a grant named req-abc and then expires
// it, asserting the same object names in both phases (the expiry path derives
// the name from metadata.name, not the verified grant).
func TestIssueThenExpirySameNames(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "req_abc", "uid-1")
	if gr.Metadata.Name != "req-abc" {
		t.Fatalf("metadata.name = %q, want req-abc", gr.Metadata.Name)
	}

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// issue: ServiceAccount aja-abc, Role and RoleBinding ajag-abc
	if f.calls[3].name != "aja-abc" || f.calls[4].name != "ajag-abc" || f.calls[5].name != "ajag-abc" {
		t.Fatalf("issue names = %v %v %v, want aja-abc ajag-abc ajag-abc", f.calls[3].name, f.calls[4].name, f.calls[5].name)
	}
	if f.calls[7].status.Phase != "Issued" {
		t.Fatalf("phase = %q, want Issued", f.calls[7].status.Phase)
	}
	if f.calls[7].status.ServiceAccount != "aja-identities/aja-abc" {
		t.Fatalf("serviceAccount = %q", f.calls[7].status.ServiceAccount)
	}

	// the fake applied the patch; now the stored grant is Issued and expired
	if f.grants[0].Status.Phase != "Issued" {
		t.Fatalf("stored phase = %q, want Issued", f.grants[0].Status.Phase)
	}
	f.grants[0].Status.ExpiresAt = testNow.Unix() - 1
	f.calls = nil

	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	// expiry: the same object names, taken from the status recorded at
	// issue time, and nothing left in the store
	wantOps := []string{"getRB", "deleteRB", "getRole", "deleteRole", "deleteSA", "patch"}
	if got := ops(f); !reflect.DeepEqual(got, wantOps) {
		t.Fatalf("ops = %v, want %v", got, wantOps)
	}
	if f.calls[1].name != "ajag-abc" || f.calls[1].namespace != "aja-lab" {
		t.Fatalf("deleteRB = %+v, want ajag-abc in aja-lab", f.calls[1])
	}
	if f.calls[3].name != "ajag-abc" || f.calls[3].namespace != "aja-lab" {
		t.Fatalf("deleteRole = %+v, want ajag-abc in aja-lab", f.calls[3])
	}
	if f.calls[4].name != "aja-abc" || f.calls[4].namespace != "aja-identities" || f.calls[4].uid == "" {
		t.Fatalf("deleteSA = %+v, want aja-abc in aja-identities on its UID", f.calls[4])
	}
	if f.calls[5].name != "req-abc" || f.calls[5].status.Phase != "Expired" {
		t.Fatalf("expiry patch = %+v, want Expired on req-abc", f.calls[5])
	}
	if len(f.objects) != 0 {
		t.Fatalf("objects left behind: %v", f.objects)
	}
}

// TestRejectedPatchPersists: after one ReconcileAll that patches Rejected, the
// fake's stored grant carries phase Rejected, and a second ReconcileAll makes
// no further patch (a grant is issued at most once).
func TestRejectedPatchPersists(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	// make the grant invalid: flip the decision to something not "approve"
	raw, _ := base64.StdEncoding.DecodeString(gr.Spec.Grant)
	var g trust.Grant
	_ = json.Unmarshal(raw, &g)
	g.Decision = "pre-approved"
	b2, _ := json.Marshal(&g)
	gr.Spec.Grant = base64.StdEncoding.EncodeToString(b2)
	gr.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b2)}

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0].op != "patch" || f.calls[0].status.Phase != "Rejected" {
		t.Fatalf("calls = %+v, want a single Rejected patch", f.calls)
	}
	if f.grants[0].Status.Phase != "Rejected" {
		t.Fatalf("stored phase = %q, want Rejected", f.grants[0].Status.Phase)
	}

	f.calls = nil
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("second reconcile touched the rejected grant: %+v", f.calls)
	}
}

// TestReplayOfIssuedGrantIsRejected: a grant deleted and recreated with the
// same name and spec (a replay by a compromised aja) is rejected: its id is
// already in the issued-grant record, and nothing is created a second time.
func TestReplayOfIssuedGrantIsRejected(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if opIndex(f, "createSA") < 0 {
		t.Fatalf("the grant was not issued: %v", ops(f))
	}
	if f.issued["req_ab12"] == "" {
		t.Fatalf("the grant id was not recorded: %v", f.issued)
	}

	// aja deletes the grant and recreates it with the same name and spec.
	f.grants = []kube.AccessGrant{gr}
	f.calls = nil
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, cl := range f.calls {
		switch cl.op {
		case "createSA", "createRole", "createRB", "createToken":
			t.Fatalf("the replay created %q again: %+v", cl.op, cl)
		}
	}
	var patch *call
	for i := range f.calls {
		if f.calls[i].op == "patch" {
			patch = &f.calls[i]
		}
	}
	if patch == nil {
		t.Fatalf("no status patch: %v", ops(f))
	}
	if patch.status.Phase != "Rejected" || patch.status.Reason != "already_issued" {
		t.Fatalf("status = %+v, want Rejected/already_issued", patch.status)
	}
}

// TestLateFailureCleansUpOnReplay: the objects were created and the grant id
// was recorded, but the status patch failed, so the grant never reached the
// "Issued" phase. The next reconcile finds the id in the issued-grant record:
// it deletes the objects of the first issue and rejects the grant as already
// issued, so a failed issue leaves nothing behind.
func TestLateFailureCleansUpOnReplay(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}, patchErr: errors.New("boom: status patch failed")}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err == nil {
		t.Fatal("expected an error when the status patch fails")
	}
	wantOps := []string{"getCM", "createCM", "updateCM", "createSA", "createRole", "createRB", "createToken", "patch"}
	if got := ops(f); !reflect.DeepEqual(got, wantOps) {
		t.Fatalf("ops = %v, want %v", got, wantOps)
	}
	if f.grants[0].Status.Phase != "" {
		t.Fatalf("stored phase = %q, want empty (the patch failed)", f.grants[0].Status.Phase)
	}
	if f.issued["req_ab12"] == "" {
		t.Fatalf("the grant id was not recorded: %v", f.issued)
	}

	// The next reconcile: the id is already recorded, so the grant is
	// rejected as already issued and the objects of the first issue are
	// deleted first.
	f.patchErr = nil
	f.calls = nil
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantOps = []string{"getCM", "getRB", "deleteRB", "getRole", "deleteRole", "deleteSA", "patch"}
	if got := ops(f); !reflect.DeepEqual(got, wantOps) {
		t.Fatalf("ops = %v, want %v", got, wantOps)
	}
	if f.calls[2].name != "ajag-ab12" || f.calls[2].namespace != "aja-lab" {
		t.Fatalf("deleteRB = %+v, want ajag-ab12 in aja-lab", f.calls[2])
	}
	if f.calls[4].name != "ajag-ab12" || f.calls[4].namespace != "aja-lab" {
		t.Fatalf("deleteRole = %+v, want ajag-ab12 in aja-lab", f.calls[4])
	}
	if f.calls[5].name != "aja-ab12" || f.calls[5].namespace != "aja-identities" {
		t.Fatalf("deleteSA = %+v, want aja-ab12 in aja-identities", f.calls[5])
	}
	if len(f.objects) != 0 {
		t.Fatalf("objects left behind: %v", f.objects)
	}
	patch := f.calls[6].status
	if patch.Phase != "Rejected" || patch.Reason != "already_issued" {
		t.Fatalf("status = %+v, want Rejected/already_issued", patch)
	}
}

// TestRecordWrittenBeforeAnyCreate: the grant id is recorded before anything
// is created for it.
func TestRecordWrittenBeforeAnyCreate(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	upd := opIndex(f, "updateCM")
	sa := opIndex(f, "createSA")
	if upd < 0 || sa < 0 {
		t.Fatalf("calls = %v, want a record write and a create", ops(f))
	}
	if upd > sa {
		t.Fatalf("the record was written after the first create: %v", ops(f))
	}
}

// TestRecordWriteFailureCreatesNothing: when the record cannot be written,
// nothing is created and the reconcile fails (the grant stays unissued and
// is retried on the next reconcile).
func TestRecordWriteFailureCreatesNothing(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}, updateErr: errors.New("boom: configmap update failed")}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err == nil {
		t.Fatal("expected an error when the record cannot be written")
	}
	for _, cl := range f.calls {
		switch cl.op {
		case "createSA", "createRole", "createRB", "createToken", "patch":
			t.Fatalf("unexpected call %q: %+v", cl.op, cl)
		}
	}
}

// TestExpiredRecordEntriesPruned: entries whose approval window has passed
// are dropped on the next write; entries in the future are kept.
func TestExpiredRecordEntriesPruned(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	past := strconv.FormatInt(testNow.Unix()-10, 10)
	future := strconv.FormatInt(testNow.Unix()+3600, 10)
	f := &fake{
		grants:   []kube.AccessGrant{gr},
		issued:   map[string]string{"req_old": past, "req_future": future},
		issuedRV: "7",
	}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.issued["req_old"]; ok {
		t.Fatalf("the expired entry was not pruned: %v", f.issued)
	}
	if f.issued["req_future"] != future {
		t.Fatalf("the future entry was changed: %v", f.issued)
	}
	if f.issued["req_ab12"] == "" {
		t.Fatalf("the new grant id was not recorded: %v", f.issued)
	}
}

// TestConflictOnRecordUpdateRetries: a conflict on the record write creates
// nothing; the next reconcile succeeds.
func TestConflictOnRecordUpdateRetries(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{
		grants:    []kube.AccessGrant{gr},
		updateErr: &kube.RequestError{Status: http.StatusConflict, Message: "the object has been modified"},
	}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err == nil {
		t.Fatal("expected an error on a conflict")
	}
	for _, cl := range f.calls {
		switch cl.op {
		case "createSA", "createRole", "createRB", "createToken", "patch":
			t.Fatalf("unexpected call %q: %+v", cl.op, cl)
		}
	}

	// The next reconcile succeeds: nothing was recorded, so the grant is
	// issued then.
	f.updateErr = nil
	f.calls = nil
	if err := c.ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if opIndex(f, "createSA") < 0 {
		t.Fatalf("the grant was not issued on the next reconcile: %v", ops(f))
	}
}

// TestMissingNamespaceFailsClosed: without the operator's own namespace the
// record cannot be found, so nothing is issued.
func TestMissingNamespaceFailsClosed(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "")
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}}
	c := &Controller{
		Cluster: f,
		Trust:   func() *trust.Config { return cfg },
		Now:     func() time.Time { return testNow },
		Log:     func(ev map[string]any) {},
	}
	if err := c.ReconcileAll(context.Background()); err == nil {
		t.Fatal("expected an error when POD_NAMESPACE is empty")
	}
	for _, cl := range f.calls {
		switch cl.op {
		case "createSA", "createRole", "createRB", "createToken", "patch":
			t.Fatalf("unexpected call %q: %+v", cl.op, cl)
		}
	}
}

// TestRecordCreateFailureCreatesNothing: when the record cannot be created,
// nothing is issued (the grant is retried on the next reconcile).
func TestRecordCreateFailureCreatesNothing(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")

	f := &fake{grants: []kube.AccessGrant{gr}, createErr: errors.New("boom: configmap create failed")}
	c := newController(f, cfg, testNow)
	if err := c.ReconcileAll(context.Background()); err == nil {
		t.Fatal("expected an error when the record cannot be created")
	}
	for _, cl := range f.calls {
		switch cl.op {
		case "createSA", "createRole", "createRB", "createToken", "patch":
			t.Fatalf("unexpected call %q: %+v", cl.op, cl)
		}
	}
}

// An unsupported grant version is rejected as unsupported_grant_version, with
// a message that names the version and the versions accepted and no digest.
func TestRejectedUnsupportedVersionHasMessageNoDigest(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	gr, _ := validGrant(t, a1, "", "uid-1")
	raw, _ := base64.StdEncoding.DecodeString(gr.Spec.Grant)
	var g trust.Grant
	_ = json.Unmarshal(raw, &g)
	g.Version = "aja/k8s-grant/5"
	b2, _ := json.Marshal(&g)
	gr.Spec.Grant = base64.StdEncoding.EncodeToString(b2)
	gr.Spec.Approvals = []kube.Assertion{signApprover(t, a1, b2)}

	f := &fake{grants: []kube.AccessGrant{gr}}
	if err := newController(f, cfg, testNow).ReconcileAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("calls = %+v, want one status patch and nothing created", f.calls)
	}
	patch := f.calls[0].status
	if patch.Phase != "Rejected" || patch.Reason != "unsupported_grant_version" {
		t.Fatalf("status = %+v, want Rejected/unsupported_grant_version", patch)
	}
	want := `grant format "aja/k8s-grant/5" is not accepted; this operator accepts aja/k8s-grant/4`
	if patch.Message != want {
		t.Fatalf("message = %q, want %q", patch.Message, want)
	}
	if patch.GrantDigest != "" {
		t.Fatalf("grantDigest = %q, want empty", patch.GrantDigest)
	}
}
