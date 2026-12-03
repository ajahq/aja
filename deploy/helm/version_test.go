package helm

import (
	"os"
	"regexp"
	"testing"
)

// The chart's version and appVersion are the release version, and the
// CHANGELOG has a heading for it.
func TestChart4VersionMatchesAppVersionAndChangelog(t *testing.T) {
	b, err := os.ReadFile("aja-server/Chart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	field := func(name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `:\s*"?([^"\s]+)"?\s*$`).FindSubmatch(b)
		if m == nil {
			t.Fatalf("Chart.yaml has no %s", name)
		}
		return string(m[1])
	}
	version, appVersion := field("version"), field("appVersion")
	if version != appVersion {
		t.Fatalf("Chart.yaml version %q != appVersion %q", version, appVersion)
	}
	cl, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^## \[` + regexp.QuoteMeta(version) + `\]`).Match(cl) {
		t.Fatalf("CHANGELOG.md has no heading ## [%s]", version)
	}
}
