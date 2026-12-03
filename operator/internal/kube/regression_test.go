package kube

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Regression tests for the shared client: listing AccessGrants must survive
// big or malformed grants, page, and reuse connections.

// A list whose body is over 1 MiB used to be truncated and fail to decode,
// so no tick ever reconciled anything again. The oversized grant alone is
// skipped (and reported); the Issued one is still seen.
func TestRegression_ListOver1MiBSkipsOnlyTheBigGrant(t *testing.T) {
	big := strings.Repeat("A", 1<<20) // one grant with a 1 MiB spec.grant
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"items":[{"metadata":{"name":"junk","uid":"u1"},"spec":{"grant":"` + big + `"}},` +
			`{"metadata":{"name":"req-ab12","uid":"u2"},"spec":{"grant":"Zw=="},"status":{"phase":"Issued","expiresAt":1}}]}`))
	}))
	var skipped []string
	c.Log = func(e map[string]any) {
		if e["event"] != "grant_skipped" || e["error"] != ErrAccessGrantTooLarge.Error() {
			t.Errorf("skip event = %v", e)
		}
		skipped = append(skipped, e["grant"].(string))
	}
	grants, err := c.ListAccessGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Metadata.Name != "req-ab12" || grants[0].Status.Phase != "Issued" {
		t.Fatalf("grants = %+v", grants)
	}
	if len(skipped) != 1 || skipped[0] != "junk" {
		t.Fatalf("skipped = %v, want [junk]", skipped)
	}
}

// A grant that does not decode is skipped and reported; the rest are kept.
func TestRegression_ListSkipsMalformedGrant(t *testing.T) {
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"items":[{"metadata":{"name":"bad"},"spec":{"grant":5}},{"metadata":{"name":"good"},"spec":{"grant":"Zw=="}}]}`)
	}))
	var skipped []string
	c.Log = func(e map[string]any) { skipped = append(skipped, e["grant"].(string)) }
	grants, err := c.ListAccessGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Metadata.Name != "good" {
		t.Fatalf("grants = %+v", grants)
	}
	if len(skipped) != 1 || skipped[0] != "bad" {
		t.Fatalf("skipped = %v, want [bad]", skipped)
	}
}

// Lists ask for pages of 100 and follow the continue token until it is
// empty; the items of every page are returned.
func TestRegression_ListPaginates(t *testing.T) {
	var queries []string
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("continue") {
		case "":
			io.WriteString(w, `{"apiVersion":"aja.dev/v1alpha1","items":[{"metadata":{"name":"g1"}}],"kind":"AccessGrantList","metadata":{"continue":"c 1","resourceVersion":"7"}}`)
		case "c 1":
			io.WriteString(w, `{"items":[{"metadata":{"name":"g2"}},{"metadata":{"name":"g3"}}],"metadata":{"continue":"c2"}}`)
		case "c2":
			io.WriteString(w, `{"metadata":{"continue":""},"items":[{"metadata":{"name":"g4"}}]}`)
		default:
			t.Errorf("unexpected continue %q", r.URL.Query().Get("continue"))
		}
	}))
	grants, err := c.ListAccessGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range grants {
		names = append(names, g.Metadata.Name)
	}
	if strings.Join(names, ",") != "g1,g2,g3,g4" {
		t.Fatalf("names = %v", names)
	}
	if len(queries) != 3 || queries[0] != "limit=100" || queries[1] != "limit=100&continue=c+1" || queries[2] != "limit=100&continue=c2" {
		t.Fatalf("queries = %q", queries)
	}
}

// One client per CA pool: sequential calls reuse the connection instead of
// opening (and leaking) a new Transport per request.
func TestRegression_CallsShareConnections(t *testing.T) {
	var mu sync.Mutex
	conns := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{}`)
	}))
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		if s == http.StateNew {
			mu.Lock()
			conns++
			mu.Unlock()
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := testConn(t, srv)
	const calls = 5
	for i := 0; i < calls; i++ {
		var out map[string]any
		if err := c.call(context.Background(), http.MethodGet, "/x", nil, &out); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if conns >= calls {
		t.Fatalf("%d connections for %d calls: no reuse", conns, calls)
	}
}

// A delete with a UID sends DeleteOptions preconditions; a 409 is reported
// as a conflict, and no UID sends no body.
func TestRegression_DeletePrecondition(t *testing.T) {
	var bodies []string
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if strings.Contains(string(b), "stale-uid") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"kind":"Status","message":"Precondition failed: UID in precondition: stale-uid, UID in object meta: real"}`)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	if err := c.DeleteRoleBinding(ctx, "aja-lab", "ajag-x", "real"); err != nil {
		t.Fatal(err)
	}
	err := c.DeleteRole(ctx, "aja-lab", "ajag-x", "stale-uid")
	if !IsConflict(err) {
		t.Fatalf("err = %v, want a conflict", err)
	}
	if err := c.DeleteServiceAccount(ctx, "aja-identities", "aja-x", ""); err != nil {
		t.Fatal(err)
	}
	var opts DeleteOptions
	if err := json.Unmarshal([]byte(bodies[0]), &opts); err != nil || opts.Kind != "DeleteOptions" || opts.Preconditions == nil || opts.Preconditions.UID != "real" {
		t.Fatalf("body[0] = %s (%v)", bodies[0], err)
	}
	if bodies[2] != "" {
		t.Fatalf("body[2] = %q, want none", bodies[2])
	}
}

// Get* return the metadata (UID and ownerReferences) of a Role/RoleBinding.
func TestRegression_GetRoleMetadata(t *testing.T) {
	var paths []string
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"kind":"Role","metadata":{"name":"ajag-x","namespace":"aja-lab","uid":"r1","ownerReferences":[{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","name":"req-x","uid":"g1"}]},"rules":[]}`)
	}))
	ctx := context.Background()
	meta, err := c.GetRole(ctx, "aja-lab", "ajag-x")
	if err != nil {
		t.Fatal(err)
	}
	if meta.UID != "r1" || len(meta.OwnerReferences) != 1 || meta.OwnerReferences[0].UID != "g1" {
		t.Fatalf("meta = %+v", meta)
	}
	if _, err := c.GetRoleBinding(ctx, "aja-lab", "ajag-x"); err != nil {
		t.Fatal(err)
	}
	if paths[0] != "GET /apis/rbac.authorization.k8s.io/v1/namespaces/aja-lab/roles/ajag-x" ||
		paths[1] != "GET /apis/rbac.authorization.k8s.io/v1/namespaces/aja-lab/rolebindings/ajag-x" {
		t.Fatalf("paths = %v", paths)
	}
}

// Create* write the API server's object (its UID) back into the argument.
func TestRegression_CreateWritesBackUID(t *testing.T) {
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &in)
		md := in["metadata"].(map[string]any)
		md["uid"] = "assigned-" + md["name"].(string)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(in)
	}))
	ctx := context.Background()
	sa := &ServiceAccount{Metadata: ObjectMeta{Name: "aja-x", Namespace: "aja-identities"}}
	if err := c.CreateServiceAccount(ctx, sa); err != nil {
		t.Fatal(err)
	}
	role := &Role{Metadata: ObjectMeta{Name: "ajag-x", Namespace: "aja-lab"}}
	if err := c.CreateRole(ctx, role); err != nil {
		t.Fatal(err)
	}
	rb := &RoleBinding{Metadata: ObjectMeta{Name: "ajag-x", Namespace: "aja-lab"}}
	if err := c.CreateRoleBinding(ctx, rb); err != nil {
		t.Fatal(err)
	}
	if sa.Metadata.UID != "assigned-aja-x" || role.Metadata.UID != "assigned-ajag-x" || rb.Metadata.UID != "assigned-ajag-x" {
		t.Fatalf("uids = %q %q %q", sa.Metadata.UID, role.Metadata.UID, rb.Metadata.UID)
	}
}
