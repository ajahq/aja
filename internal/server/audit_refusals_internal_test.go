package server

import (
	"bytes"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
	"log/slog"
	"strings"
	"testing"
)

// Migration: the start logs one WARN for each offending item, naming the
// text, the line and the code.
func TestLogModelWarningsNamesEachItem(t *testing.T) {
	t.Parallel()
	texts := policy.ModelTexts{
		People: "roles {\n  owners = [\"gracie\"]\n}\n",
		Targets: `ssh_host "Web1" {
  address   = "10.0.0.5:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy"]
}
`,
		Rules: "",
	}
	m, errs := policy.CompileModel(texts, policy.ModelOptions{Legacy: true})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var buf bytes.Buffer
	c := &config.Config{StateFile: t.TempDir() + "/state.json"}
	logModelWarnings(c, m, slog.New(slog.NewTextHandler(&buf, nil)))
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "code=bad_name_chars") || !strings.Contains(out, "text=targets") {
		t.Fatalf("log = %q, want one WARN with the code and the text", out)
	}
}
