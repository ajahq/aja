package server_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestMain preloads testdata/vclock.mjs into every node process the tests
// start: the node harnesses wait with fixed setTimeout delays to let their
// fake fetches settle, and vclock runs those timers in virtual time (same
// order, no wall-clock wait). See the header of testdata/vclock.mjs.
//
// The node harness tests skip when node is not on PATH. CI sets
// AJA_REQUIRE_NODE so a missing node fails the run instead of quietly
// skipping every browser-script test.
func TestMain(m *testing.M) {
	if os.Getenv("AJA_REQUIRE_NODE") != "" {
		if _, err := exec.LookPath("node"); err != nil {
			fmt.Fprintln(os.Stderr, "node is not on PATH and AJA_REQUIRE_NODE is set")
			os.Exit(1)
		}
	}
	if p, err := filepath.Abs(filepath.Join("testdata", "vclock.mjs")); err == nil {
		if _, err := os.Stat(p); err == nil && os.Getenv("AJA_TEST_REAL_TIMERS") == "" {
			os.Setenv("NODE_OPTIONS", "--import="+p)
		}
	}
	os.Exit(m.Run())
}
