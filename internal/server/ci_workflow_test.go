package server_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestCIWorkflowConcurrency: superseded branch runs are cancelled, tag runs
// never are.
func TestCIWorkflowConcurrency(t *testing.T) {
	t.Parallel()
	skipWithoutWorkflow(t)
	doc, err := yamlParse(readWorkflow(t))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := doc.(map[string]any)["concurrency"].(map[string]any)
	if !ok {
		t.Fatal("the workflow has no concurrency block")
	}
	g, _ := c["group"].(string)
	if !strings.Contains(g, "github.ref") {
		t.Errorf("concurrency group %q is not per ref", g)
	}
	cip, _ := c["cancel-in-progress"].(string)
	if !strings.Contains(cip, "startsWith(github.ref, 'refs/tags/')") || !strings.Contains(cip, "!") {
		t.Errorf("cancel-in-progress %q does not exclude tags", cip)
	}
}

// Checks for the CI workflow file: it must stay valid YAML, the fuzz-smoke
// job must run valid shell, and a fuzz run that failed only because the
// fuzz engine missed its own deadline must be retried once instead of
// failing the job.

// ---------------------------------------------------------------------------
// The workflow file.

// workflowPath is the maintainer's CI file. The public export of the
// repository leaves it out, and the tests that read it skip then.
var workflowPath = filepath.Join("..", "..", ".gitea", "workflows", "ci.yaml")

// skipWithoutWorkflow skips the test when the internal CI file is not present.
func skipWithoutWorkflow(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(workflowPath); os.IsNotExist(err) {
		t.Skip("internal CI file not present (.gitea/workflows/ci.yaml): skipped")
	}
}

// readWorkflow returns the text of the CI workflow file.
func readWorkflow(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatalf("read the workflow file: %v", err)
	}
	return string(b)
}

// TestCIWorkflowYAML: the workflow file is valid YAML, the release image
// waits for e2e and not for fuzz-smoke, and fuzz-smoke skips tag runs.
func TestCIWorkflowYAML(t *testing.T) {
	t.Parallel()
	skipWithoutWorkflow(t)
	doc, err := yamlParse(readWorkflow(t))
	if err != nil {
		t.Fatalf("the workflow file is not valid YAML: %v", err)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		t.Fatalf("the workflow file is not a mapping: %T", doc)
	}
	for _, key := range []string{"name", "on", "jobs"} {
		if _, ok := root[key]; !ok {
			t.Errorf("the workflow file has no %q key", key)
		}
	}
	jobs, ok := root["jobs"].(map[string]any)
	if !ok {
		t.Fatalf("the workflow file has no jobs mapping: %T", root["jobs"])
	}
	image, ok := jobs["image"].(map[string]any)
	if !ok {
		t.Fatalf("the image job is not a mapping: %T", jobs["image"])
	}
	needs, ok := image["needs"].([]any)
	if !ok {
		t.Fatalf("the image job has no needs list: %T", image["needs"])
	}
	gatedByE2E := false
	for _, n := range needs {
		if n == "e2e" {
			gatedByE2E = true
		}
		if n == "fuzz-smoke" {
			t.Errorf("the image job needs the fuzz-smoke job, so a release waits for it: %v", needs)
		}
	}
	if !gatedByE2E {
		t.Errorf("the image job does not wait for the e2e job: %v", needs)
	}
	fuzz, ok := jobs["fuzz-smoke"].(map[string]any)
	if !ok {
		t.Fatalf("the fuzz-smoke job is not a mapping: %T", jobs["fuzz-smoke"])
	}
	cond, _ := fuzz["if"].(string)
	if !strings.Contains(cond, "!startsWith(github.ref, 'refs/tags/')") {
		t.Errorf("the fuzz-smoke job does not skip tag runs: if = %q", cond)
	}
}

// TestFuzzSmokeScript: the fuzz-smoke job runs valid shell.
func TestFuzzSmokeScript(t *testing.T) {
	skipWithoutWorkflow(t)
	script := fuzzSmokeScript(t)
	sh := lookShell(t)
	file := filepath.Join(t.TempDir(), "fuzz-smoke.sh")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sh, "-n", file).CombinedOutput()
	if err != nil {
		t.Fatalf("the fuzz-smoke script is not valid shell: %v\n%s", err, out)
	}
}

// TestFuzzSmokeRetriesAMissedDeadline: a fuzz run that failed only because
// the fuzz engine missed its own deadline is run again once; every other
// failure still fails the job.
func TestFuzzSmokeRetriesAMissedDeadline(t *testing.T) {
	skipWithoutWorkflow(t)
	script := fuzzSmokeScript(t)
	sh := lookShell(t)
	cases := []struct {
		mode      string
		wantCalls int
		wantOK    bool
	}{
		{"deadline_once", 2, true},
		{"deadline_always", 2, false},
		{"deadline_with_input", 1, false},
		{"real_failure", 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			pkg := filepath.Join(dir, "internal", "grant")
			if err := os.MkdirAll(pkg, 0o755); err != nil {
				t.Fatal(err)
			}
			// The workflow looks for fuzz targets under cmd and internal.
			if err := os.MkdirAll(filepath.Join(dir, "cmd"), 0o755); err != nil {
				t.Fatal(err)
			}
			src := "package grant\n\nfunc FuzzDemo(f *testing.F) {}\n"
			if err := os.WriteFile(filepath.Join(pkg, "fuzz_test.go"), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "bin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stubDocker), 0o700); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(dir, "calls")
			file := filepath.Join(dir, "fuzz-smoke.sh")
			if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
			// The runner executes the script with errexit on.
			cmd := exec.Command(sh, "-e", file)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"STUB_DOCKER_MODE="+tc.mode,
				"STUB_DOCKER_CALLS="+calls,
			)
			out, err := cmd.CombinedOutput()
			if tc.wantOK && err != nil {
				t.Fatalf("the fuzz-smoke script failed: %v\n%s", err, out)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("the fuzz-smoke script passed, want a failure\n%s", out)
			}
			if got := stubCalls(t, calls); got != tc.wantCalls {
				t.Errorf("the fuzz target ran %d times, want %d\n%s", got, tc.wantCalls, out)
			}
		})
	}
}

// fuzzSmokeScript returns the shell script of the fuzz-smoke job.
func fuzzSmokeScript(t *testing.T) string {
	t.Helper()
	doc, err := yamlParse(readWorkflow(t))
	if err != nil {
		t.Fatalf("the workflow file is not valid YAML: %v", err)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		t.Fatalf("the workflow file is not a mapping: %T", doc)
	}
	jobs, ok := root["jobs"].(map[string]any)
	if !ok {
		t.Fatalf("the workflow file has no jobs mapping: %T", root["jobs"])
	}
	job, ok := jobs["fuzz-smoke"].(map[string]any)
	if !ok {
		t.Fatalf("the workflow file has no fuzz-smoke job: %T", jobs["fuzz-smoke"])
	}
	steps, ok := job["steps"].([]any)
	if !ok {
		t.Fatalf("the fuzz-smoke job has no steps: %T", job["steps"])
	}
	for _, s := range steps {
		step, ok := s.(map[string]any)
		if !ok || step["name"] != "fuzz" {
			continue
		}
		script, ok := step["run"].(string)
		if !ok {
			t.Fatalf("the fuzz step has no script: %T", step["run"])
		}
		return script
	}
	t.Fatal("the fuzz-smoke job has no fuzz step")
	return ""
}

// lookShell returns the path of a POSIX shell, or skips the test when there
// is none.
func lookShell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no shell on windows")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell available")
	}
	return sh
}

// stubCalls returns how often the stub docker was called.
func stubCalls(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the call counter: %v", err)
	}
	var n int
	if _, err := fmt.Sscanf(string(b), "%d", &n); err != nil {
		t.Fatalf("parse the call counter %q: %v", b, err)
	}
	return n
}

// stubDocker stands in for docker: it counts the calls and simulates the
// outcome of a fuzz run. The last argument is the package under test.
const stubDocker = `#!/bin/sh
calls=0
if [ -f "$STUB_DOCKER_CALLS" ]; then calls=$(cat "$STUB_DOCKER_CALLS"); fi
calls=$((calls + 1))
echo "$calls" > "$STUB_DOCKER_CALLS"
pkg=""
for arg in "$@"; do pkg=$arg; done
case "$STUB_DOCKER_MODE" in
deadline_once)
  echo "--- FAIL: FuzzDemo (0.00s)"
  echo "    fuzz_test.go:1: fuzzing input: context deadline exceeded"
  if [ "$calls" -gt 1 ]; then
    echo "PASS"
    exit 0
  fi
  echo "FAIL"
  exit 1
  ;;
deadline_always)
  echo "--- FAIL: FuzzDemo (0.00s)"
  echo "    fuzz_test.go:1: fuzzing input: context deadline exceeded"
  echo "FAIL"
  exit 1
  ;;
deadline_with_input)
  echo "--- FAIL: FuzzDemo (0.00s)"
  echo "    fuzz_test.go:1: fuzzing input: context deadline exceeded"
  mkdir -p "$pkg/testdata/fuzz/FuzzDemo"
  echo "boom" > "$pkg/testdata/fuzz/FuzzDemo/stub"
  echo "FAIL"
  exit 1
  ;;
real_failure)
  echo "--- FAIL: FuzzDemo (0.00s)"
  echo "    fuzz_test.go:1: unexpected value"
  echo "FAIL"
  exit 1
  ;;
*)
  echo "PASS"
  ;;
esac
`

// ---------------------------------------------------------------------------
// A small YAML reader for the workflow file.

// yamlIndent returns the number of leading spaces of a line and the rest of
// the line.
func yamlIndent(line string) (int, string) {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n, strings.TrimRight(line[n:], " \r")
}

// yamlSeqItem reports whether a line starts a block sequence entry.
func yamlSeqItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

// yamlSplitKey splits "key: value" into its parts. The colon must be
// followed by a space, so a plain scalar may hold one.
func yamlSplitKey(text string) (key, rest string, ok bool) {
	single, double := false, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		case c == ':' && !single && !double:
			if i+1 == len(text) || text[i+1] == ' ' {
				return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:]), true
			}
		}
	}
	return "", "", false
}

// yamlScalar reads a plain, quoted or flow scalar.
func yamlScalar(s string) any {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []any{}
		}
		items := yamlFlowItems(inner)
		out := make([]any, 0, len(items))
		for _, item := range items {
			out = append(out, yamlScalar(item))
		}
		return out
	}
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// yamlFlowItems splits the items of a flow sequence.
func yamlFlowItems(s string) []string {
	var out []string
	depth := 0
	single, double := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'' && !double:
			single = !single
		case c == '"' && !single:
			double = !double
		case (c == '[' || c == '{') && !single && !double:
			depth++
		case (c == ']' || c == '}') && !single && !double:
			depth--
		case c == ',' && depth == 0 && !single && !double:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// yamlBlockIndicator reports whether a value is a block scalar indicator
// ("|", "|-", ">2" and the like).
func yamlBlockIndicator(s string) bool {
	if s == "" || (s[0] != '|' && s[0] != '>') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c != '-' && c != '+' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// yamlExplicitIndent returns the indentation a block scalar indicator
// states, or zero when it states none.
func yamlExplicitIndent(indicator string) int {
	n := 0
	for i := 1; i < len(indicator); i++ {
		c := indicator[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// yamlReader reads the YAML subset the workflow file uses.
type yamlReader struct {
	lines []string
	i     int
}

// yamlParse reads nested mappings, block sequences, plain, quoted and flow
// scalars and block scalars. It fails on anything else, so a broken
// workflow file fails the test.
func yamlParse(src string) (any, error) {
	r := &yamlReader{lines: strings.Split(src, "\n")}
	for n, line := range r.lines {
		lead := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		if strings.Contains(lead, "\t") {
			return nil, fmt.Errorf("line %d: tab in the indentation", n+1)
		}
	}
	r.skip()
	if r.i >= len(r.lines) {
		return nil, nil
	}
	indent, _ := yamlIndent(r.lines[r.i])
	v, err := r.value(indent)
	if err != nil {
		return nil, err
	}
	r.skip()
	if r.i < len(r.lines) {
		return nil, fmt.Errorf("line %d: unexpected content", r.i+1)
	}
	return v, nil
}

// skip passes the blank lines and the comment lines.
func (r *yamlReader) skip() {
	for r.i < len(r.lines) {
		text := strings.TrimSpace(r.lines[r.i])
		if text == "" || strings.HasPrefix(text, "#") {
			r.i++
			continue
		}
		return
	}
}

// value reads the block that starts at the current line.
func (r *yamlReader) value(indent int) (any, error) {
	r.skip()
	if r.i >= len(r.lines) {
		return nil, nil
	}
	ind, text := yamlIndent(r.lines[r.i])
	if ind != indent {
		return nil, fmt.Errorf("line %d: indentation %d, want %d", r.i+1, ind, indent)
	}
	if yamlSeqItem(text) {
		return r.sequence(indent)
	}
	return r.mapping(indent)
}

// mapping reads the mapping entries at the given indentation.
func (r *yamlReader) mapping(indent int) (any, error) {
	m := map[string]any{}
	for {
		r.skip()
		if r.i >= len(r.lines) {
			break
		}
		ind, text := yamlIndent(r.lines[r.i])
		if ind < indent || yamlSeqItem(text) {
			break
		}
		if ind > indent {
			return nil, fmt.Errorf("line %d: unexpected indentation", r.i+1)
		}
		key, rest, ok := yamlSplitKey(text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected a mapping entry, got %q", r.i+1, text)
		}
		if _, dup := m[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", r.i+1, key)
		}
		r.i++
		switch {
		case rest == "":
			v, err := r.nested(indent)
			if err != nil {
				return nil, err
			}
			m[key] = v
		case yamlBlockIndicator(rest):
			s, err := r.blockScalar(indent, rest)
			if err != nil {
				return nil, err
			}
			m[key] = s
		default:
			m[key] = yamlScalar(rest)
		}
	}
	return m, nil
}

// nested reads the value of a key that has none on its own line.
func (r *yamlReader) nested(indent int) (any, error) {
	save := r.i
	r.skip()
	if r.i >= len(r.lines) {
		return nil, nil
	}
	ind, text := yamlIndent(r.lines[r.i])
	if ind > indent {
		return r.value(ind)
	}
	if ind == indent && yamlSeqItem(text) {
		return r.sequence(indent)
	}
	r.i = save
	return nil, nil
}

// sequence reads the sequence entries at the given indentation.
func (r *yamlReader) sequence(indent int) (any, error) {
	items := []any{}
	for {
		r.skip()
		if r.i >= len(r.lines) {
			break
		}
		ind, text := yamlIndent(r.lines[r.i])
		if ind != indent || !yamlSeqItem(text) {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(text, "-"))
		if rest == "" {
			r.i++
			v, err := r.nested(indent)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
			continue
		}
		// The dash becomes spaces, so the entry is a block at the column
		// its content starts in.
		itemIndent := indent + 1 + (len(text) - 1 - len(rest))
		r.lines[r.i] = strings.Repeat(" ", itemIndent) + rest
		if _, _, ok := yamlSplitKey(rest); ok {
			v, err := r.mapping(itemIndent)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
			continue
		}
		r.i++
		items = append(items, yamlScalar(rest))
	}
	return items, nil
}

// blockScalar reads a block scalar: the lines that follow with an
// indentation deeper than the key.
func (r *yamlReader) blockScalar(indent int, indicator string) (string, error) {
	blockIndent := -1
	if n := yamlExplicitIndent(indicator); n > 0 {
		blockIndent = indent + n
	}
	var content []string
	for r.i < len(r.lines) {
		line := r.lines[r.i]
		if strings.TrimSpace(line) == "" {
			content = append(content, "")
			r.i++
			continue
		}
		ind, _ := yamlIndent(line)
		if ind <= indent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		if ind < blockIndent {
			break
		}
		content = append(content, line[blockIndent:])
		r.i++
	}
	for len(content) > 0 && content[len(content)-1] == "" {
		content = content[:len(content)-1]
	}
	return strings.Join(content, "\n") + "\n", nil
}
