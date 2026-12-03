package trust

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The grant version is a parse-level gate. A version that is not accepted
// gets unsupported_grant_version; every other malformed grant stays bad_grant.
func TestGrantVersionReasons(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	good, _ := passing(t, []approverKey{a1})
	v4 := string(good)
	if !strings.Contains(v4, `"version":"aja/k8s-grant/4"`) {
		t.Fatalf("test grant has an unexpected shape: %s", v4)
	}
	withVersion := func(v string) string {
		return strings.Replace(v4, `"version":"aja/k8s-grant/4"`, v, 1)
	}
	cases := []struct {
		name string
		doc  string
		code string
		msg  string
	}{
		{"v4 passes", v4, "", ""},
		{"v3", withVersion(`"version":"aja/k8s-grant/3"`), ErrUnsupportedVersion,
			`grant format "aja/k8s-grant/3" is not accepted; this operator accepts aja/k8s-grant/4`},
		{"v5", withVersion(`"version":"aja/k8s-grant/5"`), ErrUnsupportedVersion,
			`grant format "aja/k8s-grant/5" is not accepted; this operator accepts aja/k8s-grant/4`},
		{"v5 with a key v4 does not know", withVersion(`"version":"aja/k8s-grant/5","new_field":1`), ErrUnsupportedVersion,
			`grant format "aja/k8s-grant/5" is not accepted; this operator accepts aja/k8s-grant/4`},
		{"v5 whose fields have other types", `{"version":"aja/k8s-grant/5","id":7,"ttl_seconds":"long"}`, ErrUnsupportedVersion,
			`grant format "aja/k8s-grant/5" is not accepted; this operator accepts aja/k8s-grant/4`},
		{"garbage version string", withVersion(`"version":"banana"`), ErrUnsupportedVersion,
			`grant format "banana" is not accepted; this operator accepts aja/k8s-grant/4`},
		{"long version string is cut", withVersion(`"version":"` + strings.Repeat("x", 500) + `"`), ErrUnsupportedVersion,
			`grant format "` + strings.Repeat("x", 64) + `..." is not accepted; this operator accepts aja/k8s-grant/4`},
		{"control characters are escaped", withVersion(`"version":"a\nb\u001b[31m"`), ErrUnsupportedVersion,
			`grant format "a\nb\x1b[31m" is not accepted; this operator accepts aja/k8s-grant/4`},
		{"empty version", withVersion(`"version":""`), ErrBadGrant, ""},
		{"missing version", strings.Replace(v4, `"version":"aja/k8s-grant/4",`, "", 1), ErrBadGrant, ""},
		{"version is not a string", withVersion(`"version":4`), ErrBadGrant, ""},
		{"version is null", withVersion(`"version":null`), ErrBadGrant, ""},
		{"version key in another case", withVersion(`"Version":"aja/k8s-grant/5"`), ErrBadGrant, ""},
		{"v4 with an unknown key", withVersion(`"version":"aja/k8s-grant/4","new_field":1`), ErrBadGrant, ""},
		{"not JSON", "banana", ErrBadGrant, ""},
		{"JSON but not an object", `["aja/k8s-grant/5"]`, ErrBadGrant, ""},
		{"empty object", `{}`, ErrBadGrant, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := Spec{Grant: base64.StdEncoding.EncodeToString([]byte(tc.doc))}
			spec.Approvals = append(spec.Approvals, signApprover(t, a1, []byte(tc.doc)))
			_, err := Verify(cfg, "req-ab12", spec, testNow)
			if tc.code == "" {
				if err != nil {
					t.Fatalf("want a pass, got %v", err)
				}
				return
			}
			if Code(err) != tc.code {
				t.Fatalf("want %s, got %v", tc.code, err)
			}
			if Message(err) != tc.msg {
				t.Fatalf("message = %q, want %q", Message(err), tc.msg)
			}
		})
	}
}

// The accepted versions are a list: adding a second one makes that version
// pass and lists both in the message for any other.
func TestGrantVersionList(t *testing.T) {
	old := AcceptedGrantVersions
	t.Cleanup(func() { AcceptedGrantVersions = old })
	AcceptedGrantVersions = []string{"aja/k8s-grant/4", "aja/k8s-grant/5"}

	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	good, _ := passing(t, []approverKey{a1})
	run := func(v string) error {
		doc := strings.Replace(string(good), `"version":"aja/k8s-grant/4"`, `"version":"`+v+`"`, 1)
		spec := Spec{Grant: base64.StdEncoding.EncodeToString([]byte(doc))}
		spec.Approvals = append(spec.Approvals, signApprover(t, a1, []byte(doc)))
		_, err := Verify(cfg, "req-ab12", spec, testNow)
		return err
	}
	for _, v := range []string{"aja/k8s-grant/4", "aja/k8s-grant/5"} {
		if err := run(v); err != nil {
			t.Fatalf("%s: want a pass, got %v", v, err)
		}
	}
	err := run("aja/k8s-grant/6")
	want := `grant format "aja/k8s-grant/6" is not accepted; this operator accepts aja/k8s-grant/4, aja/k8s-grant/5`
	if Code(err) != ErrUnsupportedVersion || Message(err) != want {
		t.Fatalf("v6: got %v / %q, want %s / %q", err, Message(err), ErrUnsupportedVersion, want)
	}
}

// A grant with an unsupported version is refused before any approval is
// looked at: it carries none and still gets the version reason, and a
// supported version with no approvals gets past the gate to the quorum.
func TestGrantVersionGateComesFirst(t *testing.T) {
	a1 := newApprover(t, "cred1")
	cfg := newConfig(t, []approverKey{a1}, 1)
	good, _ := passing(t, []approverKey{a1})
	doc := strings.Replace(string(good), `"version":"aja/k8s-grant/4"`, `"version":"aja/k8s-grant/5"`, 1)
	spec := Spec{Grant: base64.StdEncoding.EncodeToString([]byte(doc))}
	if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrUnsupportedVersion {
		t.Fatalf("no approvals, v5: want unsupported_grant_version, got %v", err)
	}
	spec = Spec{Grant: base64.StdEncoding.EncodeToString(good)}
	if _, err := Verify(cfg, "req-ab12", spec, testNow); Code(err) != ErrNotEnoughApprovals {
		t.Fatalf("no approvals, v4: want not_enough_approvals, got %v", err)
	}
}
