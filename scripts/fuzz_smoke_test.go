package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestFuzzSmokeRetriesAMissedDeadline: a fuzz run that failed only because the fuzz
// engine missed its own deadline is run again once; every other failure still fails
// the script.
func TestFuzzSmokeRetriesAMissedDeadline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no shell on windows")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell available")
	}
	script, err := filepath.Abs("fuzz-smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sh, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("fuzz-smoke.sh is not valid shell: %v\n%s", err, out)
	}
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
			for _, d := range []string{pkg, filepath.Join(dir, "cmd"), filepath.Join(dir, "operator"), filepath.Join(dir, "bin")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			src := "package grant\n\nfunc FuzzDemo(f *testing.F) {}\n"
			if err := os.WriteFile(filepath.Join(pkg, "fuzz_test.go"), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "bin", "go"), []byte(stubGo), 0o700); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(dir, "calls")
			// The runner executes the script with errexit on.
			cmd := exec.Command(sh, "-e", script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
				"STUB_GO_MODE="+tc.mode,
				"STUB_GO_CALLS="+calls,
			)
			out, err := cmd.CombinedOutput()
			if tc.wantOK && err != nil {
				t.Fatalf("the fuzz-smoke script failed: %v\n%s", err, out)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("the fuzz-smoke script passed, want a failure\n%s", out)
			}
			b, err := os.ReadFile(calls)
			if err != nil {
				t.Fatalf("read the call counter: %v", err)
			}
			var n int
			if _, err := fmt.Sscanf(string(b), "%d", &n); err != nil {
				t.Fatalf("parse the call counter %q: %v", b, err)
			}
			if n != tc.wantCalls {
				t.Errorf("the fuzz target ran %d times, want %d\n%s", n, tc.wantCalls, out)
			}
		})
	}
}

// stubGo stands in for go: it counts the calls and simulates the outcome of a fuzz
// run. The last argument is the package under test.
const stubGo = `#!/bin/sh
calls=0
if [ -f "$STUB_GO_CALLS" ]; then calls=$(cat "$STUB_GO_CALLS"); fi
calls=$((calls + 1))
echo "$calls" > "$STUB_GO_CALLS"
pkg=""
for arg in "$@"; do pkg=$arg; done
case "$STUB_GO_MODE" in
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
