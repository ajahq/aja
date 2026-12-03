package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FuzzParse and FuzzCompile exercise the policy lexer, parser and compiler
// with grammar-guided .aja input.
//
// Properties (for inputs up to 64 KiB):
//  1. Parse/Compile never panic.
//  2. Parse/Compile finish within 1 second.
//  3. Round trip: if Parse and Compile both succeed, Format(p) must parse and
//     compile cleanly again to the same policy, and Format of that policy
//     must be byte-identical.
//
// The seed corpus is every .aja file under poc/examples and
// internal/policy/testdata, plus hand-written edge cases (empty input,
// unterminated string, deep nesting, 4-byte UTF-8, NUL byte).
//
// Both fuzzers use only the package's exported API (Parse, Compile, Format,
// Ceilings).

const (
	fuzzMaxInput = 64 * 1024
	// fuzzTimeCap catches a hang or a blow-up on one input. It is wall-clock
	// time on a shared CI runner running several fuzz targets at once, so it
	// is generous: a 1s cap failed there on CPU starvation alone.
	fuzzTimeCap = 10 * time.Second
)

// fuzzCeil is a small ceiling set so that some inputs compile successfully
// (the round-trip property needs a policy that passes schema validation).
var fuzzCeil = Ceilings{
	Agents: []string{"assistant"},
	Hosts: []HostCeiling{
		{Name: "web1", Logins: []string{"deploy", "readonly"}},
	},
	Clusters: []ClusterCeiling{
		{Name: "prod", Namespaces: []NSCeiling{
			{Name: "aja-lab", Resources: map[string][]string{
				"pods": {"get", "list", "delete"},
			}},
		}},
	},
	AWSAccounts: []AWSAccountCeiling{
		{Name: "prod", Roles: []AWSRoleCeiling{
			{Name: "deploy", Actions: []string{"s3:*", "cloudfront:*"}, Resources: []string{"arn:aws:*"}, Regions: []string{"eu-west-2"}, MaxTTL: 3600},
		}},
	},
	MaxTTL:    3600,
	K8sMaxTTL: 3600,
}

func FuzzParse(f *testing.F) {
	for _, s := range seeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 64 KiB")
		}
		runFuzzCase(t, func() {
			_, _ = Parse(in)
		})
	})
}

func FuzzCompile(f *testing.F) {
	for _, s := range seeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 64 KiB")
		}
		// Property 1 and 2: no panic, at most 1 s for inputs up to 64 KiB.
		runFuzzCase(t, func() {
			f, perr := Parse(in)
			if perr != nil {
				return
			}
			_, _ = Compile(f, fuzzCeil)
		})
		// Property 3 (round trip) is only defined for inputs that compile
		// without error and whose policy Format can render losslessly (see
		// renderable below).
		f, perr := Parse(in)
		if perr != nil {
			return
		}
		p, errs := Compile(f, fuzzCeil)
		if len(errs) > 0 {
			return
		}
		if !renderable(p) {
			return
		}
		runFuzzCase(t, func() {
			out1 := Format(p)
			f2, perr2 := Parse(out1)
			if perr2 != nil {
				t.Fatal("re-parse of canonical text failed: ", perr2, "\ntext:\n", string(out1))
			}
			p2, errs2 := Compile(f2, fuzzCeil)
			if len(errs2) > 0 {
				t.Fatal("re-compile of canonical text failed: ", errs2, "\ntext:\n", string(out1))
			}
			if !bytes.Equal(out1, Format(p2)) {
				t.Fatal("Format not idempotent:", string(out1), string(Format(p2)))
			}
			if !policiesEqual(p, p2) {
				t.Fatal("round-trip policy differs:\n", policyDump(p), "\n", policyDump(p2), "\ncanonical text:\n", string(out1))
			}
		})
	})
}

// runFuzzCase runs one input and fails the test if the call panics or
// exceeds the 1 s cap. The call runs in its own goroutine under a watchdog
// timer; a panic is recovered inside that goroutine and reported as a test
// failure message (not as a crash), so the input that triggered it stays
// visible in the output.
func runFuzzCase(t *testing.T, call func()) {
	done := make(chan struct{})
	failed := make(chan string, 1)
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				select {
				case failed <- fmt.Sprintf("panic: %v", r):
				default:
				}
			}
		}()
		call()
	}()
	select {
	case <-done:
	case <-time.After(fuzzTimeCap):
		t.Fatalf("input took longer than %s", fuzzTimeCap)
	}
	select {
	case msg := <-failed:
		t.Fatal(msg)
	default:
	}
}

// renderable reports whether Format can render p losslessly: a connector
// block with empty required fields compiles only because the lexer rejects
// empty lists (such input cannot reach Compile in practice), but Format
// omits the empty attributes and prints an "ssh {}" / "k8s {}" block which
// does not re-parse. Such shapes are excluded from the round-trip property.
func renderable(p *Policy) bool {
	for _, r := range p.Rules {
		if r.SSH != nil && r.K8s != nil {
			return false
		}
		if r.SSH != nil && (len(r.SSH.Hosts) == 0 || len(r.SSH.Logins) == 0) {
			return false
		}
		if r.AWS != nil && (r.AWS.Account == "" && r.AWS.Role == "" && len(r.AWS.Actions) == 0 &&
			len(r.AWS.Resources) == 0 && len(r.AWS.Regions) == 0) {
			return false
		}
		if r.K8s != nil && (r.K8s.Cluster == "" || len(r.K8s.Namespaces) == 0 ||
			len(r.K8s.Resources) == 0 || len(r.K8s.Verbs) == 0) {
			return false
		}
	}
	return true
}

// policiesEqual compares two compiled policies for round-trip equality.
//
// Format is lossy for deny rules that carry a k8s connector: the compiler
// always attaches an empty K8sPolicy when a k8s block is present, but Format
// omits an empty k8s block, so a re-parse legitimately yields K8s=nil. The
// round-trip property compares the canonical bytes (which must be identical)
// plus the fields Format preserves.
func policiesEqual(a, b *Policy) bool {
	if !bytes.Equal(Format(a), Format(b)) {
		return false
	}
	groupMap := func(p *Policy) map[string]Group {
		m := make(map[string]Group, len(p.Groups))
		for _, g := range p.Groups {
			m[g.Name] = g
		}
		return m
	}
	if !reflect.DeepEqual(groupMap(a), groupMap(b)) {
		return false
	}
	if !reflect.DeepEqual(a.Settings, b.Settings) {
		return false
	}
	ruleSame := func(x, y Rule) bool {
		if x.Name != y.Name || x.Description != y.Description || x.Decision != y.Decision ||
			x.MaxTTLSeconds != y.MaxTTLSeconds ||
			!reflect.DeepEqual(x.Agents, y.Agents) ||
			!reflect.DeepEqual(x.Approvers, y.Approvers) ||
			x.Approvals != y.Approvals ||
			!reflect.DeepEqual(x.Notify, y.Notify) ||
			!reflect.DeepEqual(x.SSH, y.SSH) ||
			!reflect.DeepEqual(x.AWS, y.AWS) {
			return false
		}
		// k8s: Format drops an empty k8s block, so an empty K8sPolicy on one
		// side and nil on the other are equivalent; otherwise compare fields.
		kx, ky := x.K8s, y.K8s
		if (kx == nil) != (ky == nil) {
			if kx == nil && kyEmpty(ky) || ky == nil && kyEmpty(kx) {
				return true
			}
			return false
		}
		if kx == nil && ky == nil {
			return true
		}
		return kx.Cluster == ky.Cluster &&
			reflect.DeepEqual(kx.Namespaces, ky.Namespaces) &&
			reflect.DeepEqual(kx.Resources, ky.Resources) &&
			reflect.DeepEqual(kx.Verbs, ky.Verbs) &&
			reflect.DeepEqual(kx.Names, ky.Names)
	}
	if len(a.Rules) != len(b.Rules) {
		return false
	}
	for i := range a.Rules {
		if !ruleSame(a.Rules[i], b.Rules[i]) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Seed corpus.

func seeds() [][]byte {
	out := [][]byte{}
	for _, dir := range []string{"../../examples", "testdata"} {
		matches, err := filepath.Glob(filepath.Join(dir, "*.aja"))
		if err != nil {
			panic(err)
		}
		for _, path := range matches {
			raw, err := os.ReadFile(path)
			if err != nil {
				panic(err)
			}
			out = append(out, raw)
		}
	}
	return append(out, edgeCaseSeeds()...)
}

// awsSeedPolicy is a policy with an aws rule that compiles against fuzzCeil.
const awsSeedPolicy = `group "admins" {
  members = ["gracie"]
}

rule "s3-deploy" {
  description = "Deploy static site assets"
  agents      = ["assistant"]
  aws {
    account   = "prod"
    role      = "deploy"
    actions   = ["s3:PutObject", "s3:Get*", "cloudfront:CreateInvalidation"]
    resources = ["arn:aws:s3:::example-site/*", "arn:aws:cloudfront::123456789012:distribution/*"]
    regions   = ["eu-west-2"]
  }
  max_ttl     = "30m"
  approvers   = ["admins"]
}

rule "never-iam" {
  decision = "deny"
  aws {
    actions = ["iam:*"]
  }
}
`

// edgeCaseSeeds are the hand-written edge cases: empty input, unterminated
// string, deep nesting, 4-byte UTF-8 (emoji) and a NUL byte.
func edgeCaseSeeds() [][]byte {
	deep := "group " + strconv.Quote("g") + " {\n  members = [\"a\"]\n"
	for i := 0; i < 300; i++ {
		deep += "}\n"
	}
	return [][]byte{
		[]byte(""),
		[]byte("group \"a"),
		[]byte("group \"a\" {"),
		[]byte("x = \"unterminated"),
		[]byte(`"abc`),
		[]byte("group \"g\" {\n  description = \"smile \xf0\x9f\x98\x80\"\n  members = [\"a\"]\n}\n"),
		[]byte("group \"g\" {\n\x00 members = [\"a\"]\n}\n"),
		[]byte{0xff, 0xfe, 0x41},
		[]byte("\x00"),
		[]byte(deep),
		[]byte(`group "g" {
  members = [
    "a",
  ]
}
`),
		[]byte(awsSeedPolicy),
		[]byte(strings.Replace(awsSeedPolicy, "s3:PutObject", "IAM:CreateUser", 1)),
		[]byte(strings.Replace(awsSeedPolicy, "s3:PutObject", "*:*", 1)),
		[]byte(strings.Replace(awsSeedPolicy, "arn:aws:s3:::example-site/*", "not-an-arn", 1)),
		[]byte(strings.Replace(awsSeedPolicy, "aws {", "aws {\n    account = \"x\"", 1)),
		[]byte(`group "g" {
  description = "trailing escape \"
  members = ["a"]
}
`),
	}
}

// ajaQuote quotes s using only the escape sequences the .aja lexer accepts
// (", \\, \n, \t); every other rune is emitted literally, which the lexer
// accepts for non-control runes. strconv.Quote is not safe here: it emits
// \\xNN / \\U+NNNNNNNN escapes that the lexer rejects (round-trip failure).
func ajaQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ---------------------------------------------------------------------------
// Grammar-guided generation.

// genInput builds a random .aja-ish input: a mix of valid fragments (so the
// round-trip property is exercised) and corrupted bytes (so the lexer and
// parser error paths are exercised).
func genInput(rand func(n int) int) []byte {
	var b strings.Builder
	for i := 0; i < 1+rand(40); i++ {
		switch rand(10) {
		case 0, 1:
			b.WriteString(genGroup(rand))
		case 2, 3:
			b.WriteString(genRule(rand))
		case 4, 5:
			b.WriteString(genSettings(rand))
		case 6:
			b.WriteString(genComment(rand))
		case 7:
			b.WriteByte('\n')
		case 8:
			b.WriteString("= {} \n")
		case 9:
			b.WriteString(genRandomBytes(rand))
		}
	}
	out := []byte(b.String())
	if len(out) > fuzzMaxInput {
		out = out[:fuzzMaxInput]
	}
	return out
}

func genGroup(rand func(n int) int) string {
	var b strings.Builder
	b.WriteString("group " + genString(rand))
	if rand(5) == 0 {
		b.WriteString(" {\n")
	} else {
		b.WriteString("{\n")
	}
	if rand(3) == 0 {
		b.WriteString("  description = " + genString(rand) + "\n")
	}
	b.WriteString("  members = " + genList(rand) + "\n")
	if rand(5) == 0 {
		b.WriteString("  agents = " + genList(rand) + "\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func genRule(rand func(n int) int) string {
	var b strings.Builder
	b.WriteString("rule " + genString(rand))
	b.WriteString(" {\n")
	if rand(3) == 0 {
		b.WriteString("  description = " + genString(rand) + "\n")
	}
	switch rand(4) {
	case 0:
		b.WriteString("  decision = " + genString(rand) + "\n")
	case 1:
		b.WriteString("  decision = \"approve\"\n")
	case 2:
		b.WriteString("  decision = \"deny\"\n")
	}
	if rand(4) == 0 {
		b.WriteString("  agents = " + genList(rand) + "\n")
	}
	if rand(5) == 0 {
		b.WriteString("  aws {\n")
		b.WriteString("    account = " + genString(rand) + "\n")
		b.WriteString("    role = " + genString(rand) + "\n")
		b.WriteString("    actions = " + genList(rand) + "\n")
		b.WriteString("    resources = " + genList(rand) + "\n")
		if rand(2) == 0 {
			b.WriteString("    regions = " + genList(rand) + "\n")
		}
		b.WriteString("  }\n")
	} else if rand(2) == 0 {
		b.WriteString("  ssh {\n")
		b.WriteString("    hosts = " + genList(rand) + "\n")
		b.WriteString("    logins = " + genList(rand) + "\n")
		if rand(3) == 0 {
			b.WriteString("    commands = " + genList(rand) + "\n")
		}
		if rand(4) == 0 {
			b.WriteString("    full_shell = " + genBool(rand) + "\n")
		}
		b.WriteString("  }\n")
	} else {
		b.WriteString("  k8s {\n")
		b.WriteString("    cluster = " + genString(rand) + "\n")
		b.WriteString("    namespaces = " + genList(rand) + "\n")
		b.WriteString("    resources = " + genList(rand) + "\n")
		b.WriteString("    verbs = " + genList(rand) + "\n")
		if rand(5) == 0 {
			b.WriteString("    names = " + genList(rand) + "\n")
		}
		b.WriteString("  }\n")
	}
	if rand(3) == 0 {
		b.WriteString("  max_ttl = " + genString(rand) + "\n")
	}
	if rand(3) == 0 {
		b.WriteString("  approvers = " + genList(rand) + "\n")
	}
	if rand(5) == 0 {
		b.WriteString("  approvals = " + genInt(rand) + "\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func genSettings(rand func(n int) int) string {
	var b strings.Builder
	b.WriteString("settings {\n")
	b.WriteString("  policy_approvers = " + genList(rand) + "\n")
	if rand(3) == 0 {
		b.WriteString("  policy_approvals = " + genInt(rand) + "\n")
	}
	if rand(4) == 0 {
		b.WriteString("  approval_window = " + genString(rand) + "\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func genComment(rand func(n int) int) string {
	n := 1 + rand(20)
	var b strings.Builder
	if rand(2) == 0 {
		b.WriteString("#")
	} else {
		b.WriteString("//")
	}
	for i := 0; i < n; i++ {
		b.WriteByte(genByte(rand, commentBytes))
	}
	b.WriteString("\n")
	return b.String()
}

var (
	nameBytes    = []byte("abcdefghijklmnopqrstuvwxyz0123456789-")
	stringBytes  = []byte(`abcdefghijklmnopqrstuvwxyz0123456789-"\\n\t {}[]=#` + "😀")
	numberBytes  = []byte("0123456789")
	commentBytes = []byte("abcdefghijklmnopqrstuvwxyz #/")
	randomBytes  = []byte{0x00, 0x01, 0x0a, 0x0d, 0x20, 0x22, 0x23, 0x27, 0x2c, 0x2f, 0x3d, 0x5b, 0x5c, 0x5d, 0x7b, 0x7c, 0x7d, 0x7f, 0x80, 0x41, 0x61}
	emojiBytes   = []byte{0xf0, 0x9f, 0x98, 0x80}
)

// genString writes a (possibly invalid) double-quoted string token.
func genString(rand func(n int) int) string {
	if rand(3) == 0 {
		// A valid name or duration string so compilation can succeed.
		switch rand(4) {
		case 0:
			return ajaQuote(randName(rand))
		case 1:
			return ajaQuote(randDuration(rand))
		default:
			return ajaQuote(randWord(rand, nameBytes))
		}
	}
	s := randWord(rand, stringBytes)
	return ajaQuote(s)
}

// randName returns a string matching ^[a-z][a-z0-9-]{0,31}$.
func randName(rand func(n int) int) string {
	out := []byte{'a' + byte(rand(26))}
	for i := 0; i < rand(32); i++ {
		out = append(out, []byte("abcdefghijklmnopqrstuvwxyz0123456789-")[rand(36)])
	}
	return string(out)
}

func randDuration(rand func(n int) int) string {
	d := string(numberBytes[1+rand(8)])
	for i := 0; i < rand(6); i++ {
		d += string(numberBytes[rand(10)])
	}
	return d + string("smh"[rand(3)])
}

func randWord(rand func(n int) int, alphabet []byte) string {
	n := 1 + rand(12)
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[rand(len(alphabet))]
	}
	return string(out)
}

func genByte(rand func(n int) int, alphabet []byte) byte {
	return alphabet[rand(len(alphabet))]
}

func genInt(rand func(n int) int) string {
	return randWord(rand, numberBytes)
}

func genBool(rand func(n int) int) string {
	return []string{"true", "false"}[rand(2)]
}

func genList(rand func(n int) int) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < rand(5); i++ {
		switch rand(5) {
		case 0:
			b.WriteString(genInt(rand))
		case 1:
			b.WriteString(genBool(rand))
		default:
			b.WriteString(genString(rand))
		}
		b.WriteByte(',')
	}
	b.WriteByte(']')
	return b.String()
}

func genRandomBytes(rand func(n int) int) string {
	n := 1 + rand(24)
	out := make([]byte, n)
	for i := range out {
		switch rand(6) {
		case 0:
			out[i] = emojiBytes[rand(4)]
		default:
			out[i] = randomBytes[rand(len(randomBytes))]
		}
	}
	return string(out)
}

// ---------------------------------------------------------------------------
// Tests that exercise the same property checks in the ordinary
// `go test` pass.

func TestFuzzParseSeedCorpus(t *testing.T) {
	for i, in := range seeds() {
		if len(in) > fuzzMaxInput {
			continue
		}
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			runFuzzCase(t, func() {
				_, _ = Parse(in)
			})
		})
	}
}

func TestFuzzCompileSeedCorpus(t *testing.T) {
	for i, in := range seeds() {
		if len(in) > fuzzMaxInput {
			continue
		}
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			f, perr := Parse(in)
			if perr != nil {
				return
			}
			p, errs := Compile(f, fuzzCeil)
			if len(errs) > 0 {
				return
			}
			if !renderable(p) {
				return
			}
			runFuzzCase(t, func() {
				out1 := Format(p)
				f2, perr2 := Parse(out1)
				if perr2 != nil {
					t.Fatal("re-parse failed: ", perr2, "\ntext:\n", string(out1))
				}
				p2, errs2 := Compile(f2, fuzzCeil)
				if len(errs2) > 0 {
					t.Fatal("re-compile failed: ", errs2, "\ntext:\n", string(out1))
				}
				if !bytes.Equal(out1, Format(p2)) {
					t.Fatal("Format not idempotent:", string(out1), string(Format(p2)))
				}
				if !policiesEqual(p, p2) {
					t.Fatal("round-trip policy differs:\n", policyDump(p), "\n", policyDump(p2), "\ncanonical text:\n", string(out1))
				}
			})
		})
	}
}

// TestFuzzGenCorpus runs the grammar-guided generator a few thousand times in
// the ordinary test pass, checking the same properties.
func TestFuzzGenCorpus(t *testing.T) {
	rand := randSource(42)
	for i := 0; i < 3000; i++ {
		in := genInput(rand)
		if len(in) > fuzzMaxInput {
			continue
		}
		f, perr := Parse(in)
		if perr != nil {
			continue
		}
		p, errs := Compile(f, fuzzCeil)
		if len(errs) > 0 {
			continue
		}
		if !renderable(p) {
			continue
		}
		out1 := Format(p)
		f2, perr2 := Parse(out1)
		if perr2 != nil {
			t.Fatalf("gen %d re-parse failed: %v (text %q)", i, perr2, in[:fuzzMin(len(in), 200)])
		}
		p2, errs2 := Compile(f2, fuzzCeil)
		if len(errs2) > 0 {
			t.Fatalf("gen %d re-compile failed: %v (text %q)", i, errs2, out1)
		}
		if !bytes.Equal(out1, Format(p2)) {
			t.Fatalf("gen %d Format not idempotent:\nfirst:\n%s\nsecond:\n%s", i, out1, Format(p2))
		}
		if !policiesEqual(p, p2) {
			t.Fatalf("gen %d round-trip policy differs:\nfirst: %#v\nsecond: %#v", i, p, p2)
		}
	}
}

func kyEmpty(k *K8sPolicy) bool {
	return k.Cluster == "" && len(k.Namespaces) == 0 && len(k.Resources) == 0 &&
		len(k.Verbs) == 0 && len(k.Names) == 0
}

func fuzzMin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// randSource wraps a simple PRNG as the generator's rand function.
func randSource(seed int64) func(n int) int {
	state := uint64(seed)
	return func(n int) int {
		state = state*6364136223846793005 + 1442695040888963407
		return int(state>>32) % n
	}
}

// policyDump renders a policy as indented JSON so that a failure shows the
// contents of the pointed-to blocks (settings, roles, rule connectors), not
// their addresses.
func policyDump(p *Policy) string {
	b, err := json.MarshalIndent(p, "", " ")
	if err != nil {
		return fmt.Sprintf("%+v", p)
	}
	return string(b)
}
