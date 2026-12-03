package policy

import (
	"errors"
	"strings"
	"testing"
)

func TestBroadCommand(t *testing.T) {
	t.Parallel()
	refused := []string{
		// A glob character anywhere: an allow command is an exact string.
		"*", "* -x", "*foo", "b* -c", "ls *", "sudo systemctl restart *", "systemctl status ngin?", "cat /etc/[a-z]*", "ls {a,b}",
		// Shells and interpreters, with or without a path, in any case.
		"bash", "bash -c x", "/bin/sh", "/usr/bin/zsh -c x", "dash", "ksh", "fish", "Bash", "SH",
		"python3 x", "python -c x", "/usr/bin/python3.12", "perl -e x", "ruby x", "node x", "env x", "/usr/bin/env FOO=1 ls",
		// Versioned interpreters.
		"perl5.36.0 x", "ruby3.1 x", "php8.2 x", "lua5.4 x", "tclsh8.6", "ksh93", "node18 x", "pypy3 x",
		// Wrappers and root shells.
		"sudo bash", "sudo -u root bash", "sudo env bash", "sudo nice bash", "sudo /bin/sh -c x", "doas sh",
		"sudo -i", "sudo -s", "sudo --login", "sudo -u root -s", "sudo -Es", "doas -s", "sudo",
		"su", "su -", "su root", "su - root -c id", "chroot /", "chroot /srv ls", "runuser -u x ls", "pkexec ls", "systemd-run ls",
		// Programs that start a shell, a pty, a pager or another program.
		"script /dev/null", "screen", "tmux", "ssh host", "vi x", "vim x", "nano x", "less x", "more x", "man ls",
		"socat - x", "nc host 1", "ncat host 1", "xargs ls", "flock /tmp/x ls", "nohup ls", "timeout 5 ls", "watch ls",
		"find / -exec ls ;", "find / -execdir ls ;", "find / -ok ls ;", "sudo find / -ok ls ;", "rsync --rsh=/bin/sh a b", "x -e=bash", "sudo -u root -s", "sudo find / -okdir ls ;", "git -c core.pager=x log", "git log --to-command=x", "tar --to-command=x -xf y",
		"", "  ",
	}
	for _, c := range refused {
		if BroadCommand(c) == "" {
			t.Errorf("BroadCommand(%q) = ok, want refused", c)
		}
	}
	allowed := []string{
		// Options after the wrapped program belong to that program.
		"sudo du -sh /var", "sudo tcpdump -i eth0 -c 10", "sudo ss -s",
		"systemctl status nginx", "sudo systemctl restart nginx", "sudo systemctl status nginx", "journalctl -u nginx", "ls -la /var/log",
		"cat /etc/hostname", "/usr/bin/uptime", "sudo -u deploy systemctl reload nginx", "tail -n 100 /var/log/syslog",
		"shutdown -h now", "bashful --help", "find /var/log -name x", "systemctl restart php8.2-fpm", "systemctl status ssh",
		"echo hello", "uptime", "df -h",
	}
	for _, c := range allowed {
		if why := BroadCommand(c); why != "" {
			t.Errorf("BroadCommand(%q) = %q, want ok", c, why)
		}
	}
}

func hardTexts(rules string) ModelTexts {
	t := mTexts()
	t.Rules = rules
	return t
}

func hardWant(t *testing.T, texts ModelTexts, text, code, mention string) {
	t.Helper()
	_, errs := CompileModel(texts, mOpts())
	for _, e := range errs {
		if e.Text == text && e.Code == code {
			if mention != "" && !strings.Contains(e.Msg, mention) {
				t.Errorf("%s message %q does not mention %q", code, e.Msg, mention)
			}
			return
		}
	}
	t.Fatalf("want %s error %q, got %v", text, code, errs)
}

const hardAllowRule = `rule "star" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = [%s]
  }
  max_ttl = "10m"
}
`

func TestAllowRuleCommandsRefusedAtCompile(t *testing.T) {
	t.Parallel()
	for _, c := range []string{`"*"`, `"sudo *"`, `"bash -c *"`, `"/bin/sh"`, `"ls", "python3 x"`} {
		hardWant(t, hardTexts(sprintf(hardAllowRule, c)), TextRules, CodeBroadCommand, `rule star`)
	}
	// A narrow command compiles, and an approve rule may hold what an allow rule may not.
	if _, errs := CompileModel(hardTexts(sprintf(hardAllowRule, `"systemctl status nginx"`)), mOpts()); len(errs) > 0 {
		t.Fatalf("narrow allow command refused: %v", errs)
	}
	approve := `rule "a" {
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["*", "bash -c *"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`
	if _, errs := CompileModel(hardTexts(approve), mOpts()); len(errs) > 0 {
		t.Fatalf("approve rule with a broad command refused: %v", errs)
	}
}

func TestDenyCommandsRefusedAtCompile(t *testing.T) {
	t.Parallel()
	deny := `rule "no-rm" {
  decision = "deny"
  ssh {
    hosts    = ["web1"]
    commands = ["rm *"]
  }
}
`
	hardWant(t, hardTexts(deny), TextRules, CodeDenyCommands, "allow list of commands")
	ok := strings.Replace(deny, `    commands = ["rm *"]`+"\n", `    logins   = ["root"]`+"\n", 1)
	if _, errs := CompileModel(hardTexts(ok), mOpts()); len(errs) > 0 {
		t.Fatalf("deny on host and login refused: %v", errs)
	}
}

func TestK8sWildcardRefusedAtCompile(t *testing.T) {
	t.Parallel()
	rule := `rule "k" {
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = [%s]
    verbs      = [%s]
  }
  max_ttl   = "30m"
  approvers = ["role:admin"]
}
`
	mk := func(res, verbs string) string { return strings.Replace(sprintf(rule, res), "%s", verbs, 1) }
	hardWant(t, hardTexts(mk(`"pods"`, `"get", "*"`)), TextRules, CodeWildcardK8s, "verb")
	hardWant(t, hardTexts(mk(`"*"`, `"get"`)), TextRules, CodeWildcardK8s, "resource")
	deny := `rule "d" {
  decision = "deny"
  k8s {
    verbs = ["*"]
  }
}
`
	hardWant(t, hardTexts(deny), TextRules, CodeWildcardK8s, "verb")
	// Targets text: a verb or a resource that is "*".
	tg := mTexts()
	tg.Targets = strings.Replace(mTargets, `verbs = ["get", "list"]`, `verbs = ["get", "*"]`, 1)
	hardWant(t, tg, TextTargets, CodeWildcardK8s, "verb")
	tg.Targets = strings.Replace(mTargets, `resource "pods"`, `resource "*"`, 1)
	hardWant(t, tg, TextTargets, CodeWildcardK8s, "resource")
	if _, errs := CompileModel(hardTexts(mk(`"pods"`, `"get"`)), mOpts()); len(errs) > 0 {
		t.Fatalf("named verb and resource refused: %v", errs)
	}
}

func TestTargetNameAndLoginAlphabet(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ old, new string }{
		{`ssh_host "web1"`, `ssh_host "Web1"`},
		{`logins    = ["deploy", "readonly"]`, `logins    = ["deploy", "Root"]`},
		{`logins    = ["deploy", "readonly"]`, `logins    = ["deploy", "r*"]`},
		{`logins    = ["deploy", "readonly"]`, `logins    = ["deploy", "röot"]`},
		{`cluster "prod"`, `cluster "Prod"`},
		{`namespace "aja-lab"`, `namespace "Aja-Lab"`},
	} {
		tg := mTexts()
		tg.Targets = strings.Replace(mTargets, c.old, c.new, 1)
		hardWant(t, tg, TextTargets, CodeNameAlphabet, "")
	}
}

// A running policy that holds what is now refused still compiles in legacy
// mode, with one warning for each item; a proposal is strict for its own text only.
func TestLegacyCompileWarnsInsteadOfRefusing(t *testing.T) {
	t.Parallel()
	rules := sprintf(hardAllowRule, `"*"`) + `rule "no-rm" {
  decision = "deny"
  ssh {
    hosts    = ["web1"]
    commands = ["rm *"]
  }
}
`
	texts := hardTexts(rules)
	if _, errs := CompileModel(texts, mOpts()); len(errs) == 0 {
		t.Fatal("strict compile accepted it")
	}
	o := mOpts()
	o.Legacy = true
	m, errs := CompileModel(texts, o)
	if len(errs) > 0 {
		t.Fatalf("legacy compile refused: %v", errs)
	}
	if len(m.Policy.Rules) != 2 {
		t.Fatalf("rules = %d, want both kept", len(m.Policy.Rules))
	}
	got := map[string]bool{}
	for _, w := range m.Warnings {
		got[w.Code] = true
		if w.Text != TextRules || w.Line == 0 {
			t.Errorf("warning %+v lacks its text or line", w)
		}
	}
	if !got[CodeBroadCommand] || !got[CodeDenyCommands] {
		t.Errorf("warnings = %v, want broad_command and deny_commands", m.Warnings)
	}
	if m.Ceilings.hard != nil {
		t.Error("the model keeps the sink of the compile")
	}

}

// N4: all three texts are compiled strictly in a proposal. While the texts in
// force hold refused items, only a Rules or Targets proposal that removes some
// and adds none may apply.
func TestProposalAcrossTextsWhileLegacyItemsRemain(t *testing.T) {
	t.Parallel()
	o := mOpts()
	bad1 := sprintf(hardAllowRule, `"*"`)
	bad2 := `rule "no-rm" {
  decision = "deny"
  ssh {
    hosts    = ["web1"]
    commands = ["rm *"]
  }
}
`
	good := sprintf(hardAllowRule, `"uptime"`)
	cur := hardTexts(bad1 + bad2)
	check := func(name string, texts ModelTexts, changed string, wantOK bool, mention string) {
		t.Helper()
		m, errs := CompileProposal(cur, texts, changed, o)
		if wantOK != (len(errs) == 0 && m != nil) {
			t.Errorf("%s: errs = %v, want ok=%v", name, errs, wantOK)
			return
		}
		if !wantOK {
			found := false
			for _, e := range errs {
				if strings.Contains(e.Msg, mention) && strings.Contains(e.Msg, "fix it first") {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: errors %v do not name %q and say to fix it first", name, errs, mention)
			}
		}
	}
	// People and an unrelated Targets change fail and name the rule.
	pp := cur
	pp.People = strings.Replace(mPeople, `members     = ["gracie", "alice"]`, `members     = ["gracie", "alice", "bob"]`, 1)
	check("people proposal", pp, TextPeople, false, "rule star")
	tt := cur
	tt.Targets = strings.Replace(mTargets, `ssh_max_ttl = "2h"`, `ssh_max_ttl = "1h"`, 1)
	check("targets proposal that removes nothing", tt, TextTargets, false, "rule star")
	// A Rules proposal that keeps both items, or adds one, fails.
	check("rules unchanged", cur, TextRules, false, "rule star")
	check("rules adds", hardTexts(bad1+bad2+strings.Replace(bad1, `"star"`, `"star2"`, 1)), TextRules, false, "rule star2")
	// A Rules proposal must clear every refused item from Rules: removing only
	// one does not apply (it could widen the other in the same change).
	check("rules removes one", hardTexts(good+bad2), TextRules, false, "")
	check("rules removes all", hardTexts(good), TextRules, true, "")
	// With no refused item in force, a proposal that adds one fails, whatever text it is.
	clean := hardTexts(good)
	if _, errs := CompileProposal(clean, hardTexts(bad1), TextRules, o); len(errs) == 0 {
		t.Error("a new refused item was accepted")
	}
	if m, errs := CompileProposal(clean, clean, TextPeople, o); len(errs) > 0 || m == nil {
		t.Errorf("a clean proposal refused: %v", errs)
	}
}

// N5: `*` in a host or login glob matches the whole alphabet of a name,
// underscore included, so a deny `*` sees svc_user and db_1.
func TestGlobStarMatchesUnderscoreNames(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"svc_user", "db_1", "_x", "a_b.c-d"} {
		if !MatchName("*", n) {
			t.Errorf("MatchName(*, %q) = false", n)
		}
	}
	if !MatchName("svc*", "svc_user") || !MatchName("db*", "db_1") {
		t.Error("a prefix glob misses an underscore name")
	}
	tg := mTexts()
	tg.Targets = strings.Replace(mTargets, `ssh_host "web1"`, `ssh_host "db_1"`, 1)
	tg.Targets = strings.Replace(tg.Targets, `logins    = ["deploy", "readonly"]`, `logins    = ["deploy", "svc_user"]`, 1)
	tg.Rules = `rule "no-all" {
  decision = "deny"
  ssh {
    hosts  = ["*"]
    logins = ["*"]
  }
}
`
	m, errs := CompileModel(tg, mOpts())
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	_, err := Evaluate(m.Policy, Request{Agent: "assistant", Kind: "ssh", Host: "db_1", Login: "svc_user"})
	var ee *EvaluationError
	if !errors.As(err, &ee) || ee.Code != ErrDenied {
		t.Fatalf("Evaluate = %v, want denied_by_policy", err)
	}
}
