package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
)

// The binary says which version it is, the changelog says what the
// release contains, and the passkey prompt says "aja" instead of "aja-poc".

// releaseCapture runs f with the given stream (os.Stdout or os.Stderr)
// redirected to a pipe and returns everything written to it.
func releaseCapture(t *testing.T, stream **os.File, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := *stream
	*stream = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		done <- buf.String()
	}()
	f()
	*stream = orig
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

// releaseReadFile reads a file of the repository (a path relative to this
// package) and fails the test when it cannot be read.
func releaseReadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// releaseStamped reports whether this test binary carries the build
// information the go command stamps into a release build (vcs.revision).
func releaseStamped() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return true
		}
	}
	return false
}

// TestVersionLineWithoutBuildInfo: a binary built without build information
// says "aja dev": the version and nothing else.
func TestVersionLineWithoutBuildInfo(t *testing.T) {
	if got := versionLine("dev", nil); got != "aja dev" {
		t.Errorf("the version line without build information is %q, want %q", got, "aja dev")
	}
}

// TestVersionLineWithBuildInfo: the version line names the version, the
// short commit and the time of the build.
func TestVersionLineWithBuildInfo(t *testing.T) {
	info := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
		{Key: "vcs.time", Value: "2026-10-30T09:15:00Z"},
	}}
	got := versionLine("1.2.3", info)
	want := "aja 1.2.3 (0123456, 2026-10-30T09:15:00Z)"
	if got != want {
		t.Errorf("the version line is %q, want %q", got, want)
	}
}

// TestVersionLineWithPartOfTheBuildInfo: a build that carries only the
// commit, or only the time, still says what it knows.
func TestVersionLineWithPartOfTheBuildInfo(t *testing.T) {
	revision := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"},
	}}
	if got, want := versionLine("dev", revision), "aja dev (0123456)"; got != want {
		t.Errorf("the version line with only a revision is %q, want %q", got, want)
	}
	when := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.time", Value: "2026-10-30T09:15:00Z"},
	}}
	if got, want := versionLine("dev", when), "aja dev (2026-10-30T09:15:00Z)"; got != want {
		t.Errorf("the version line with only a time is %q, want %q", got, want)
	}
	empty := &debug.BuildInfo{}
	if got, want := versionLine("dev", empty), "aja dev"; got != want {
		t.Errorf("the version line without VCS settings is %q, want %q", got, want)
	}
}

// TestShortRevision: the commit is shortened to the seven characters git
// shows.
func TestShortRevision(t *testing.T) {
	if got, want := shortRevision("0123456789abcdef"), "0123456"; got != want {
		t.Errorf("shortRevision of a long hash is %q, want %q", got, want)
	}
	if got, want := shortRevision("0123456"), "0123456"; got != want {
		t.Errorf("shortRevision of a short hash is %q, want %q", got, want)
	}
}

// TestVersionPrintsTheLine: "aja version" and "aja --version" print the
// version line and do nothing else.
func TestVersionPrintsTheLine(t *testing.T) {
	if releaseStamped() {
		t.Skip("this test binary carries build information")
	}
	for _, arg := range []string{"version", "--version"} {
		out := releaseCapture(t, &os.Stdout, func() {
			if err := run([]string{arg}); err != nil {
				t.Errorf("aja %s failed: %v", arg, err)
			}
		})
		if out != "aja dev\n" {
			t.Errorf("aja %s printed %q, want %q", arg, out, "aja dev\n")
		}
	}
}

// TestServerLogsTheVersionAtStartUp: the server says which version it is
// when it starts.
func TestServerLogsTheVersionAtStartUp(t *testing.T) {
	if releaseStamped() {
		t.Skip("this test binary carries build information")
	}
	out := releaseCapture(t, &os.Stderr, func() {
		// The config file does not exist: the server stops right after it
		// has said which version it is.
		_ = runServer([]string{"--config", filepath.Join(t.TempDir(), "missing.json")})
	})
	if !strings.Contains(out, `"msg":"starting"`) || !strings.Contains(out, `"version":"aja dev"`) {
		t.Errorf("the server did not log its version at start-up: %q", out)
	}
}

// TestChangelog: the repository has a changelog in the Keep a Changelog
// format: an "Unreleased" section first, then released versions, each
// headed "## [X.Y.Z] - YYYY-MM-DD".
func TestChangelog(t *testing.T) {
	const path = "../../CHANGELOG.md"
	text := releaseReadFile(t, path)
	for _, want := range []string{
		"# Changelog",
		"## [Unreleased]",
		"### Added",
		"### Security",
		"keepachangelog.com",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not contain %q", path, want)
		}
	}
	release := regexp.MustCompile(`^## \[\d+\.\d+\.\d+\] - \d{4}-\d{2}-\d{2}$`)
	first := true
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "## ") {
			continue
		}
		if first {
			if line != "## [Unreleased]" {
				t.Errorf("%s: the first section is %q, want \"## [Unreleased]\"", path, line)
			}
			first = false
			continue
		}
		if !release.MatchString(line) {
			t.Errorf("%s: section %q is not \"## [X.Y.Z] - YYYY-MM-DD\"", path, line)
		}
	}
}
