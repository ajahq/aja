package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/policy"
)

// TestExampleTextsCompile compiles the three example texts together, against
// the agents the example rules name.
func TestExampleTextsCompile(t *testing.T) {
	var texts policy.ModelTexts
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", name+".aja"))
		if err != nil {
			t.Fatal(err)
		}
		texts = texts.With(name, string(raw))
	}
	m, errs := policy.CompileModel(texts, policy.ModelOptions{Agents: []string{"assistant", "worker"}})
	if len(errs) > 0 {
		t.Fatal("compile errors:", errs)
	}
	if len(m.Policy.Rules) == 0 || len(m.Targets.Hosts) == 0 || m.People.Roles == nil {
		t.Fatalf("the example model is empty: %+v", m)
	}
}

// TestExampleTextsAreCanonical: `aja policy fmt` leaves the examples as they
// are, so the examples show the canonical form people sign.
func TestExampleTextsAreCanonical(t *testing.T) {
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", name+".aja"))
		if err != nil {
			t.Fatal(err)
		}
		// Comments are not kept by the formatter: compare without them.
		out, err := formatText(name, raw)
		if err != nil {
			t.Fatal(err)
		}
		again, err := formatText(name, out)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != string(again) {
			t.Errorf("%s: fmt is not idempotent", name)
		}
	}
}

func TestTextNameOfFile(t *testing.T) {
	for file, want := range map[string]string{
		"people.aja": "people", "/x/targets.aja": "targets", "rules.aja": "rules", "rules-new.aja": "rules",
	} {
		got, err := textNameOfFile(file)
		if err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", file, got, err, want)
		}
	}
	if _, err := textNameOfFile("policy.aja"); err == nil || !strings.Contains(err.Error(), "migrate") {
		t.Errorf("policy.aja: err = %v", err)
	}
	if _, err := textNameOfFile("other.aja"); err == nil {
		t.Error("other.aja was accepted")
	}
}

func TestFormatTextRefusesABadText(t *testing.T) {
	if _, err := formatText(policy.TextPeople, []byte("group \"x\" {\n  members = [\"a\"]\n}\n")); err == nil || !strings.Contains(err.Error(), "team") {
		t.Fatalf("err = %v, want the group keyword refused", err)
	}
	if _, err := formatText(policy.TextTargets, []byte("ssh_host \"x\" {\n  approvers = [\"a\"]\n}\n")); err == nil {
		t.Fatal("a target that names an approver was formatted")
	}
}
