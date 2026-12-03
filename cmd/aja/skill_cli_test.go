package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"text/template"
)

// runProbe runs the real CLI with args and returns its error. A panic (the
// flag parser panics on a flag with no value) is returned as an error.
func runProbe(args []string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return run(args)
}

// skillQuotes returns the code spans and the code blocks of the rendered
// skill, one string per span and one per fenced block.
func skillQuotes(doc string) (spans, blocks []string) {
	fence := regexp.MustCompile("(?s)```[^\n]*\n(.*?)```")
	for _, m := range fence.FindAllStringSubmatch(doc, -1) {
		blocks = append(blocks, m[1])
	}
	rest := fence.ReplaceAllString(doc, "")
	for _, m := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(rest, -1) {
		spans = append(spans, m[1])
	}
	return spans, blocks
}

// TestSkillCommandsMatchTheCLI keeps the served skill honest: every
// "aja <subcommand>" it quotes in a code span or block is a subcommand the
// binary has, and every --flag it quotes is a flag that the binary accepts
// (after that subcommand when it is quoted with one). The check asks the real
// parser: a flag the CLI does not know is refused with "unknown flag".
func TestSkillCommandsMatchTheCLI(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "server", "skills", "aja.md"))
	if err != nil {
		t.Fatal(err)
	}
	var doc bytes.Buffer
	if err := template.Must(template.New("skill").Parse(string(raw))).Execute(&doc, struct{ URL string }{"https://aja.example.com"}); err != nil {
		t.Fatal(err)
	}
	// No probe may reach for a token, a server or the user's files.
	t.Setenv("AJA_TOKEN", "")
	t.Setenv("AJA_TOKEN_FILE", "")
	t.Setenv("HOME", t.TempDir())

	subcommands := map[string]bool{}
	accepts := map[string]bool{} // "sub --flag" -> the CLI takes it
	known := func(sub, flag string) bool {
		key := sub + " " + flag
		if v, ok := accepts[key]; ok {
			return v
		}
		// "x" is the value of a flag that takes one; a flag that takes none
		// then fails on "x", which still names a different argument.
		args := strings.Fields(sub)
		if strings.HasPrefix(sub, "policy") {
			args = append(args, "FILE") // else the policy commands take the flag for the file name
		}
		err := runProbe(append(args, flag, "x"))
		ok := err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unknown flag %q", flag))
		accepts[key] = ok
		return ok
	}
	isSub := func(sub string) bool {
		if v, ok := subcommands[sub]; ok {
			return v
		}
		err := runProbe([]string{sub, "--aja-no-such-flag", "x"})
		ok := !(err != nil && strings.Contains(err.Error(), "unknown subcommand"))
		subcommands[sub] = ok
		return ok
	}
	// The probe itself must be able to tell: a made-up flag and a made-up
	// subcommand are refused.
	if known("request", "--aja-no-such-flag") || isSub("aja-no-such-subcommand") {
		t.Fatal("the probe accepts a flag or a subcommand that does not exist")
	}

	type quote struct{ sub, flag string }
	var quotes []quote
	flagRe := regexp.MustCompile(`^--[a-z][a-z0-9-]*`)
	subRe := regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	scan := func(text string, needAja bool) {
		text = strings.ReplaceAll(text, "\\\n", " ")
		for _, line := range strings.Split(text, "\n") {
			toks := strings.Fields(line)
			sub, sawAja := "", false
			for i, tok := range toks {
				switch tok {
				case "aja", "./aja":
					sawAja, sub = true, ""
					if i+1 < len(toks) && subRe.MatchString(toks[i+1]) {
						sub = toks[i+1]
						quotes = append(quotes, quote{sub: sub})
					}
				default:
					if f := flagRe.FindString(tok); f != "" && (sawAja || !needAja) {
						quotes = append(quotes, quote{sub: sub, flag: f})
					}
				}
			}
		}
	}
	spans, blocks := skillQuotes(doc.String())
	for _, s := range spans {
		scan(s, false) // a span such as `--rule` names a flag on its own
	}
	for _, b := range blocks {
		scan(b, true) // a block also holds other tools (curl): only aja lines count
	}
	if len(quotes) < 10 {
		t.Fatalf("found only %d aja commands and flags in the skill: the scan has gone blind", len(quotes))
	}

	all := []string{"request", "k8s", "aws", "mcp", "enroll", "join", "server", "policy check", "policy fmt"}
	bad := map[string]bool{}
	for _, q := range quotes {
		switch {
		case q.flag == "":
			if !isSub(q.sub) {
				bad[fmt.Sprintf("subcommand %q is not a command of the aja binary", q.sub)] = true
			}
		case q.sub != "" && isSub(q.sub):
			subs := []string{q.sub}
			if q.sub == "policy" { // its flags belong to its own subcommands
				subs = []string{"policy check", "policy fmt"}
			}
			ok := false
			for _, s := range subs {
				ok = ok || known(s, q.flag)
			}
			if !ok {
				bad[fmt.Sprintf("%q is not a flag of `aja %s`", q.flag, q.sub)] = true
			}
		default:
			ok := false
			for _, s := range all {
				ok = ok || known(s, q.flag)
			}
			if !ok {
				bad[fmt.Sprintf("%q is not a flag of any aja command", q.flag)] = true
			}
		}
	}
	var msgs []string
	for m := range bad {
		msgs = append(msgs, m)
	}
	sort.Strings(msgs)
	if len(msgs) > 0 {
		t.Error(errors.New("the skill (internal/server/skills/aja.md) quotes what the CLI does not have:\n  " + strings.Join(msgs, "\n  ")))
	}
}

// A tokenless aja mcp must have --server: a fleet key file never chooses it.
func TestMCPWithoutTokenNeedsServer(t *testing.T) {
	t.Setenv("AJA_TOKEN", "")
	t.Setenv("AJA_TOKEN_FILE", "")
	err := runMCP(nil)
	if err == nil || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("runMCP without token and server: %v", err)
	}
}

// AJA_TOKEN and AJA_TOKEN_FILE together: the CLI and aja mcp both refuse, and
// aja mcp does so at start-up, before it serves anything.
func TestBothTokenVariablesRefused(t *testing.T) {
	f := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(f, []byte("filetok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AJA_TOKEN", "envtok")
	t.Setenv("AJA_TOKEN_FILE", f)
	for name, err := range map[string]error{
		"mcp":      runMCP([]string{"--server", "http://127.0.0.1:1"}),
		"mcp bare": runMCP(nil),
		"request":  runRequest([]string{"--host", "h", "--login", "l", "--ttl", "1h", "--reason", "r"}),
	} {
		if err == nil || !strings.Contains(err.Error(), "both set") {
			t.Errorf("%s with both set: %v", name, err)
		}
	}
}
