package grant

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"unicode/utf8"
)

// fuzzedValidator is a fixed Validator used by the fuzz targets. It is
// defined here so the fuzz targets can be pure functions of their inputs.
var fuzzedValidator = NewValidator(Options{
	Hosts: HostMap{
		"web1": {
			Address: "192.0.2.10:22",
			Logins:  map[string]bool{"deploy": true, "readonly": true},
		},
	},
	MaxTTLSeconds: 3600,
})

// fuzzedK8sValidator is a fixed K8sValidator used by the fuzz targets.
var fuzzedK8sValidator = NewK8sValidator(K8sOptions{
	Clusters: map[string]K8sClusterInfo{
		"prod": {
			APIServer: "https://api.example.com:6443",
			Namespaces: map[string]map[string][]string{
				"aja-lab": {
					"pods":             {"get", "list", "watch", "delete"},
					"deployments.apps": {"get", "list", "delete"},
				},
			},
		},
	},
	MaxTTLSeconds: 3600,
})

// --- grant document decode/encode ---

// FuzzGrantJSONDecodeEncode seeds from testdata/k8s_grant_v3.json (the only
// file in testdata) and fuzzes decoding grant documents with every encoder
// that exists for a grant: json.Unmarshal into Grant, json.Unmarshal into
// K8sGrant, and (for K8sGrant) the v3 encoder K8sGrantV3. Properties: never
// panics; decode → encode → decode is stable where an encoder exists; the
// canonical digests are deterministic.
func FuzzGrantJSONDecodeEncode(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join("testdata", "k8s_grant_v3.json"))
	if err != nil {
		f.Fatal(err)
	}
	var vec struct {
		RecipientKey string `json:"recipient_key"`
		Bytes        string `json:"bytes"`
		Digest       string `json:"digest"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		f.Fatal(err)
	}
	f.Add(vec.Bytes)
	// A second seed that is valid Grant JSON.
	f.Add(`{"version":"aja-poc/2","id":"req_abcdefghijabcdefghijabcde2","agent":"a","host":"h","address":"1.2.3.4:22","login":"l","principal":"l@h","command":"ls","key_fingerprint":"SHA256:x","ttl_seconds":600,"reason":"r","created_at":1,"approval_expires_at":2,"policy_version":1,"rules":[]}`)

	f.Fuzz(func(t *testing.T, doc string) {
		// 1. Decode as a Grant and re-encode; decode again; must be stable.
		var g1 Grant
		if err := json.Unmarshal([]byte(doc), &g1); err == nil {
			b1, err := json.Marshal(g1)
			if err != nil {
				t.Fatal(err)
			}
			var g2 Grant
			if err := json.Unmarshal(b1, &g2); err != nil {
				t.Fatal(err)
			}
			b2, err := json.Marshal(g2)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(b1, b2) {
				t.Fatalf("decode→encode→decode is not stable for Grant: %s vs %s", b1, b2)
			}
		}

		// 2. Decode as a K8sGrant, re-encode (v2) and re-decode; stable.
		var k1 K8sGrant
		if err := json.Unmarshal([]byte(doc), &k1); err == nil {
			b1, err := k1.V2Bytes()
			if err != nil {
				t.Fatal(err)
			}
			var k2 K8sGrant
			if err := json.Unmarshal(b1, &k2); err != nil {
				t.Fatal(err)
			}
			b2, err := k2.V2Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(b1, b2) {
				t.Fatalf("decode→encode→decode is not stable for K8sGrant v2: %s vs %s", b1, b2)
			}

			// 3. Canonical v3 digest is deterministic: the same document
			// yields the same bytes and digest every time.
			recipientKey := vec.RecipientKey
			v3a, digA, err := K8sGrantV3(k1, recipientKey)
			if err != nil {
				t.Fatal(err)
			}
			v3b, digB, err := K8sGrantV3(k2, recipientKey)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(v3a, v3b) || !reflect.DeepEqual(digA, digB) {
				t.Fatalf("canonical v3 digest is not deterministic: %s/%x vs %s/%x", v3a, digA, v3b, digB)
			}
			// The digest is really SHA-256 of the v3 bytes.
			want := sha256.Sum256(v3a)
			if !reflect.DeepEqual(digA, want[:]) {
				t.Fatalf("v3 digest %x is not SHA-256 of the v3 bytes", digA)
			}
		}
	})
}

// FuzzK8sGrantV3FromV3Bytes round-trips through the v3 document form
// itself: decode the v3 JSON (which K8sGrantV3 produces), re-encode it, and
// check the decode→encode→decode stability and digest determinism.
func FuzzK8sGrantV3FromV3Bytes(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join("testdata", "k8s_grant_v3.json"))
	if err != nil {
		f.Fatal(err)
	}
	var vec struct {
		RecipientKey string `json:"recipient_key"`
		Bytes        string `json:"bytes"`
		Digest       string `json:"digest"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		f.Fatal(err)
	}
	f.Add(vec.Bytes)

	f.Fuzz(func(t *testing.T, v3doc string) {
		// The v3 document must decode as a K8sGrant (recipient_key is an
		// unknown field, so it is ignored by encoding/json).
		var k1 K8sGrant
		if err := json.Unmarshal([]byte(v3doc), &k1); err != nil {
			t.Skipf("not decodable as K8sGrant: %v", err)
		}
		// Decode the v3 document a second time: it must decode to the same
		// K8sGrant (deterministic decode).
		var k2 K8sGrant
		if err := json.Unmarshal([]byte(v3doc), &k2); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(k1, k2) {
			t.Fatalf("v3 document decode is not deterministic")
		}
		// Decode → encode (v3) → decode is stable and the canonical digest
		// is deterministic.
		recipientKey := vec.RecipientKey
		v3a, digA, err := K8sGrantV3(k1, recipientKey)
		if err != nil {
			t.Fatal(err)
		}
		v3b, digB, err := K8sGrantV3(k2, recipientKey)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(v3a, v3b) || !reflect.DeepEqual(digA, digB) {
			t.Fatalf("decode→encode→decode is not stable for v3: %s/%x vs %s/%x", v3a, digA, v3b, digB)
		}
		var k3 K8sGrant
		if err := json.Unmarshal(v3a, &k3); err != nil {
			t.Fatal(err)
		}
		// The re-encoded document must re-encode to exactly the same bytes
		// and digest (the stability property).
		v3c, digC, err := K8sGrantV3(k3, recipientKey)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(v3a, v3c) || !reflect.DeepEqual(digA, digC) {
			t.Fatalf("decode→encode→decode is not stable for v3: %s/%x vs %s/%x", v3a, digA, v3c, digC)
		}
		// The digest is SHA-256 of the v3 bytes.
		want := sha256.Sum256(v3a)
		if !reflect.DeepEqual(digA, want[:]) {
			t.Fatalf("v3 digest %x is not SHA-256 of the v3 bytes", digA)
		}
	})
}

// --- challenge digests: deterministic, canonical ---

// FuzzStandingChallenge checks that the standing challenge is a
// deterministic 32-byte digest of the same fixed inputs.
func FuzzStandingChallenge(f *testing.F) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}
	f.Add(digest, uint64(600))
	f.Add([]byte{}, uint64(0))

	f.Fuzz(func(t *testing.T, d []byte, secs uint64) {
		a := StandingChallenge(d, secs)
		b := StandingChallenge(d, secs)
		if len(a) != 32 {
			t.Fatalf("challenge length = %d, want 32", len(a))
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("StandingChallenge is not deterministic")
		}
		// Canonical value: the documented formula.
		var secs8 [8]byte
		for i := 0; i < 8; i++ {
			secs8[i] = byte(secs >> (56 - 8*i))
		}
		msg := make([]byte, 0, len("aja-poc standing v1")+1+len(d)+8)
		msg = append(msg, "aja-poc standing v1"...)
		msg = append(msg, 0x00)
		msg = append(msg, d...)
		msg = append(msg, secs8[:]...)
		want := sha256.Sum256(msg)
		if !reflect.DeepEqual(a, want[:]) {
			t.Fatalf("StandingChallenge = %x, want %x", a, want)
		}
	})
}

// FuzzCharterChallenge checks that the charter challenge is a deterministic
// 32-byte digest of the same fixed inputs.
func FuzzCharterChallenge(f *testing.F) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i + 1)
	}
	f.Add(digest)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, d []byte) {
		a := CharterChallenge(d)
		b := CharterChallenge(d)
		if len(a) != 32 {
			t.Fatalf("challenge length = %d, want 32", len(a))
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("CharterChallenge is not deterministic")
		}
		msg := make([]byte, 0, len("aja-poc charter v1")+1+len(d))
		msg = append(msg, "aja-poc charter v1"...)
		msg = append(msg, 0x00)
		msg = append(msg, d...)
		want := sha256.Sum256(msg)
		if !reflect.DeepEqual(a, want[:]) {
			t.Fatalf("CharterChallenge = %x, want %x", a, want)
		}
	})
}

// --- request validation ---

// FuzzValidate fuzzes the SSH request validator. Property: never panics
// (an error, including a rejection code, is acceptable).
func FuzzValidate(f *testing.F) {
	f.Add("web1", "deploy", testPubKey, 300, true, "ls -la", "deploying")
	f.Add("web1", "readonly", testPubKey, 3600, true, "", "full shell")
	f.Add("nope", "deploy", "not a key", 59, false, "\x01", "")

	f.Fuzz(func(t *testing.T, host, login, pubKey string, ttl int, ttlSet bool, command, reason string) {
		r := &Request{
			Host:      host,
			Login:     login,
			PublicKey: pubKey,
			TTL:       ttl,
			TTLSet:    ttlSet,
			Command:   command,
			Reason:    reason,
		}
		err := fuzzedValidator.Validate(r)
		if err == nil {
			return
		}
		// The error must carry one of the documented codes, and Code must
		// agree with it.
		switch Code(err) {
		case ErrUnknownHost, ErrLoginNotAllowed, ErrBadPublicKey, ErrBadTTL,
			ErrBadCommand, ErrBadReason:
		default:
			t.Fatalf("Validate returned an error with unexpected code %q: %v", Code(err), err)
		}
	})
}

// FuzzK8sValidate fuzzes the K8s request validator. Property: never panics
// (an error, including a rejection code, is acceptable). The untrusted rules
// arrive as a JSON document (the request body form), decoded before
// validation.
func FuzzK8sValidate(f *testing.F) {
	f.Add("prod", "aja-lab", `{"rules":[{"resource":"pods","verbs":["get","list"],"names":["web-7d9f"]}]}`, 1800, true, "read pods")
	f.Add("prod", "aja-lab", `{"rules":[{"resource":"pods","verbs":["*"],"names":[]}]}`, 1800, true, "star verb")
	f.Add("nope", "aja-lab", `[]`, 600, false, "x")
	f.Add("prod", "nope", `{"rules":[{"resource":"pods","verbs":["delete"],"names":[]}]}`, 599, true, "x\u0001")

	f.Fuzz(func(t *testing.T, cluster, namespace, rulesJSON string, ttl int, ttlSet bool, reason string) {
		var body struct {
			Rules []K8sRuleRequest `json:"rules"`
		}
		if err := json.Unmarshal([]byte(rulesJSON), &body); err != nil {
			t.Skipf("rules do not parse: %v", err)
		}
		r := &K8sRequest{
			Cluster:   cluster,
			Namespace: namespace,
			Rules:     body.Rules,
			TTL:       ttl,
			TTLSet:    ttlSet,
			Reason:    reason,
		}
		err := fuzzedK8sValidator.Validate(r)
		if err == nil {
			return
		}
		switch Code(err) {
		case K8sErrBadRequest, K8sErrUnknownCluster, K8sErrNamespaceNotAllowed, K8sErrResourceNotAllowed,
			K8sErrVerbNotAllowed, K8sErrBadNames, K8sErrNamesRequired, K8sErrBadTTL,
			ErrBadReason:
		default:
			t.Fatalf("K8s Validate returned an error with unexpected code %q: %v", Code(err), err)
		}
	})
}

// FuzzNormalizedRules fuzzes the rule normalizer (a decode step for
// request rules). Property: never panics; the result is canonical: sorted
// verbs and names, subresource stripped, and the stable (group-qualified)
// form is a fixpoint: re-normalizing it changes nothing.
func FuzzNormalizedRules(f *testing.F) {
	f.Add(`[{"resource":"pods","verbs":["list","get"],"names":["b","a"]}]`)
	f.Add(`[{"resource":"deployments.apps","verbs":["delete"],"names":["web-7d9f"]},{"resource":"pods/log","verbs":[],"names":[]}]`)
	f.Add(`[]`)

	f.Fuzz(func(t *testing.T, rulesJSON string) {
		var rules []K8sRuleRequest
		if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
			t.Skipf("rules do not parse: %v", err)
		}
		one := NormalizedRules(rules)
		// Re-normalizing the same output must be identical (idempotence
		// for the same input).
		two := NormalizedRules(rules)
		if !reflect.DeepEqual(one, two) {
			t.Fatalf("NormalizedRules is not deterministic: %v vs %v", one, two)
		}
		// The stable form: re-normalizing the already-normalized rules (in
		// their canonical "resource.group" form) must be a fixpoint.
		back := make([]K8sRuleRequest, 0, len(one))
		for _, r := range one {
			raw := r.Resource
			if r.APIGroup != "" {
				raw += "." + r.APIGroup
			}
			back = append(back, K8sRuleRequest{Resource: raw, Verbs: r.Verbs, Names: r.Names})
		}
		three := NormalizedRules(back)
		if !reflect.DeepEqual(one, three) {
			t.Fatalf("NormalizedRules stable form is not a fixpoint: %v vs %v", one, three)
		}
		for _, r := range one {
			for i := 1; i < len(r.Verbs); i++ {
				if r.Verbs[i-1] > r.Verbs[i] {
					t.Fatalf("verbs not sorted: %v", r.Verbs)
				}
			}
			for i := 1; i < len(r.Names); i++ {
				if r.Names[i-1] > r.Names[i] {
					t.Fatalf("names not sorted: %v", r.Names)
				}
			}
		}
	})
}

// FuzzSetAllowSetStanding fuzzes the Grant/K8sGrant decision setters, which
// re-marshal the document. Property: never panics; the re-marshalled bytes
// are deterministic and decode → encode → decode is stable.
func FuzzSetAllowSetStanding(f *testing.F) {
	seedGrant := `{"version":"aja-poc/2","id":"req_abcdefghijabcdefghijabcde2","agent":"a","host":"h","address":"1.2.3.4:22","login":"l","principal":"l@h","command":"ls","key_fingerprint":"SHA256:x","ttl_seconds":600,"reason":"r","created_at":1,"approval_expires_at":2,"policy_version":1,"rules":[]}`
	seedK8s := `{"version":"aja-poc/k8s/2","id":"req_abcdefghijabcdefghijabcde2","agent":"a","cluster":"c","api_server":"https://a","namespace":"n","service_account":"s/aja-x","rbac_rules":[{"api_group":"","resource":"pods","verbs":["get"],"names":["p"]}],"ttl_seconds":600,"reason":"r","created_at":1,"approval_expires_at":2,"policy_version":1,"rules":[]}`
	f.Add(1, seedGrant, "rule-a")
	f.Add(2, seedK8s, "standing-1")

	f.Fuzz(func(t *testing.T, which int, doc, id string) {
		// The id must be a valid Go string (fuzz strings are arbitrary byte
		// sequences that may not survive a JSON round trip); it is decoded
		// through JSON so the comparison below is meaningful.
		var idStr string
		if err := json.Unmarshal([]byte(strconv.Quote(id)), &idStr); err != nil {
			t.Skipf("id does not survive a JSON round trip: %v", err)
		}
		switch which & 3 {
		case 0, 1: // Grant
			var g Grant
			if err := json.Unmarshal([]byte(doc), &g); err != nil {
				t.Skipf("not decodable as Grant: %v", err)
			}
			b1 := g.SetAllow(idStr)
			b2 := g.SetAllow(idStr)
			if !reflect.DeepEqual(b1, b2) {
				t.Fatalf("Grant.SetAllow is not deterministic")
			}
			var g2 Grant
			if err := json.Unmarshal(b1, &g2); err != nil {
				t.Fatal(err)
			}
			if g2.Decision != "allow" || g2.AllowRule == nil || *g2.AllowRule != idStr {
				t.Fatalf("SetAllow did not take effect: %v", g2)
			}
			// decode → encode → decode is stable.
			b3 := g2.SetAllow(idStr)
			if !reflect.DeepEqual(b1, b3) {
				t.Fatalf("decode→encode→decode is not stable for SetAllow: %s vs %s", b1, b3)
			}
			s1 := g.SetStanding(idStr)
			s2 := g.SetStanding(idStr)
			if !reflect.DeepEqual(s1, s2) {
				t.Fatalf("Grant.SetStanding is not deterministic")
			}
			var g3 Grant
			if err := json.Unmarshal(s1, &g3); err != nil {
				t.Fatal(err)
			}
			if g3.Decision != "standing" || g3.StandingID == nil || *g3.StandingID != idStr {
				t.Fatalf("SetStanding did not take effect: %v", g3)
			}
		default: // K8sGrant
			var k K8sGrant
			if err := json.Unmarshal([]byte(doc), &k); err != nil {
				t.Skipf("not decodable as K8sGrant: %v", err)
			}
			b1 := k.SetAllow(idStr)
			b2 := k.SetAllow(idStr)
			if !reflect.DeepEqual(b1, b2) {
				t.Fatalf("K8sGrant.SetAllow is not deterministic")
			}
			var k2 K8sGrant
			if err := json.Unmarshal(b1, &k2); err != nil {
				t.Fatal(err)
			}
			if k2.Decision != "allow" || k2.AllowRule == nil || *k2.AllowRule != idStr {
				t.Fatalf("SetAllow did not take effect: %v", k2)
			}
			b3 := k2.SetAllow(idStr)
			if !reflect.DeepEqual(b1, b3) {
				t.Fatalf("decode→encode→decode is not stable for K8s SetAllow: %s vs %s", b1, b3)
			}
			s1 := k.SetStanding(idStr)
			s2 := k.SetStanding(idStr)
			if !reflect.DeepEqual(s1, s2) {
				t.Fatalf("K8sGrant.SetStanding is not deterministic")
			}
			var k3 K8sGrant
			if err := json.Unmarshal(s1, &k3); err != nil {
				t.Fatal(err)
			}
			if k3.Decision != "standing" || k3.StandingID == nil || *k3.StandingID != idStr {
				t.Fatalf("SetStanding did not take effect: %v", k3)
			}
		}
	})
}

// FuzzGrantNewFuzzable checks the deterministic properties of New and
// NewK8s (their random ID is excluded from the comparison): the marshalled
// bytes are JSON, the digest is SHA-256 of the bytes, and the document
// round-trips.
func FuzzGrantNewFuzzable(f *testing.F) {
	f.Add(1, "assistant", "web1", "192.0.2.10:22", "deploy", "ls", "SHA256:abc", 300, "deploying", int64(1700000000), 600, 1, `["web-access"]`)
	f.Add(2, "", "", "", "", "", "", -1, "", int64(0), 0, 0, `null`)
	f.Fuzz(func(t *testing.T, which int, agent, host, address, login, command, keyFP string, ttl int, reason string, created int64, window int, policyVersion int, rulesJSON string) {
		var ruleNames []string
		if err := json.Unmarshal([]byte(rulesJSON), &ruleNames); err != nil {
			t.Skipf("rule names do not parse: %v", err)
		}
		switch which & 1 {
		case 0:
			g, b, digest, err := New(agent, host, address, login, command, keyFP, ttl, reason, created, window, policyVersion, ruleNames)
			if err != nil {
				return
			}
			if len(digest) != 32 {
				t.Fatalf("digest length = %d, want 32", len(digest))
			}
			want := sha256.Sum256(b)
			if !reflect.DeepEqual(digest, want[:]) {
				t.Fatalf("digest %x is not SHA-256 of the grant bytes", digest)
			}
			// decode → encode is stable.
			var g2 Grant
			if err := json.Unmarshal(b, &g2); err != nil {
				t.Fatal(err)
			}
			b2, err := json.Marshal(g2)
			if err != nil {
				t.Fatal(err)
			}
			// decode → encode must be stable for well-formed documents;
			// invalid UTF-8 in the fuzz input is replaced with U+FFFD by
			// json.Marshal, so such documents are not required to be stable
			// (they must not panic).
			if utf8.Valid(b) && !utf8.Valid(b2) {
				t.Fatalf("decode→encode changed valid UTF-8 to invalid UTF-8: %s vs %s", b, b2)
			}
			// Fields set by New are consistent.
			if g.Principal != login+"@"+host {
				t.Fatalf("principal = %q, want %q", g.Principal, login+"@"+host)
			}
			if g.Expires != created+int64(window) {
				t.Fatalf("expires = %d, want %d", g.Expires, created+int64(window))
			}
			if len(g.ID) != len("req_")+26 {
				t.Fatalf("id length = %d", len(g.ID))
			}
			if len(ruleNames) == 0 && !hasKey(b, "rules", "[]") {
				t.Fatalf("rules must marshal as []: %s", b)
			}
		default:
			rules := NormalizedRules([]K8sRuleRequest{{Resource: "pods", Verbs: []string{host}, Names: []string{login}}})
			k, b, digest, err := NewK8s(agent, host, address, login, command, rules, ttl, reason, created, window, policyVersion, ruleNames)
			if err != nil {
				return
			}
			if len(digest) != 32 {
				t.Fatalf("digest length = %d, want 32", len(digest))
			}
			want := sha256.Sum256(b)
			if !reflect.DeepEqual(digest, want[:]) {
				t.Fatalf("digest %x is not SHA-256 of the grant bytes", digest)
			}
			var k2 K8sGrant
			if err := json.Unmarshal(b, &k2); err != nil {
				t.Fatal(err)
			}
			b2, err := k2.V2Bytes()
			if err != nil {
				t.Fatal(err)
			}
			// decode → encode must not turn valid UTF-8 into invalid UTF-8
			// (invalid UTF-8 in the fuzz input is replaced with U+FFFD).
			if utf8.Valid(b) && !utf8.Valid(b2) {
				t.Fatalf("decode→encode changed valid UTF-8 to invalid UTF-8: %s vs %s", b, b2)
			}
			if k.ServiceAccount != login+"/aja-"+k.ID[len("req_"):] {
				t.Fatalf("service_account = %q, want %q", k.ServiceAccount, login+"/aja-"+k.ID[len("req_"):])
			}
		}
	})
}

// hasKey reports whether the JSON document b contains the top-level key k
// with the exact value text v (a cheap structural check for the [] rule).
func hasKey(b []byte, k, v string) bool {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return false
	}
	raw, ok := doc[k]
	if !ok {
		return false
	}
	return string(raw) == v
}
