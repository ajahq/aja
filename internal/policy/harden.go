package policy

import (
	"strings"
)

// Hardening refusals (0.4.5). Each one refuses something that older aja
// accepted. A policy that is already running may still hold it, so the
// compile has a legacy mode: the refusal is then not an error, it is a
// warning the server logs at start (one line per offending item), and the
// rule works as it did before. A new proposal is always compiled strict.

// Codes of the hardening refusals.
const (
	CodeBroadCommand = "broad_command"        // allow rule: command that could start a shell
	CodeDenyCommands = "deny_commands"        // deny rule with a commands list
	CodeWildcardK8s  = "wildcard_not_allowed" // `*` as a k8s verb or resource
	CodeNameAlphabet = "bad_name_chars"       // target name or login outside lowercase ASCII
)

// hardSink collects the hardening refusals of one compile. In legacy mode
// the refusal becomes a warning; otherwise it is an error. A nil sink is
// strict.
type hardSink struct {
	legacy bool
	warns  []Error
}

func (h *hardSink) add(add func(int, int, string, string), line, col int, code, msg string) {
	if h != nil && h.legacy {
		h.warns = append(h.warns, Error{Line: line, Col: col, Code: code, Msg: msg})
		return
	}
	add(line, col, code, msg)
}

// shellWords are the programs that run a command line or a script they are
// given, and interpreters. A name with digits or dots after it (perl5.36.0,
// ruby3.1, php8.2, lua5.4, tclsh8.6, ksh93, node18, python3.12) is the same
// program: shellWord strips them before the lookup.
var shellWords = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"csh": true, "tcsh": true, "ash": true, "busybox": true, "rbash": true,
	"perl": true, "ruby": true, "node": true, "nodejs": true, "php": true,
	"lua": true, "luajit": true, "tclsh": true, "wish": true, "env": true,
	"pwsh": true, "powershell": true, "awk": true, "gawk": true, "mawk": true,
	"expect": true, "python": true, "pypy": true, "ipython": true, "irb": true,
	"julia": true, "rscript": true, "deno": true, "bun": true, "gdb": true,
	"make": true, "at": true, "crontab": true,
}

// spawnWords are programs that start a shell, a pty, a pager or a remote
// session themselves, or run another program they are given. An allow rule
// may not start with one of them (find only with an option that runs a
// program, see BroadCommand).
var spawnWords = map[string]bool{
	"su": true, "chroot": true, "runuser": true, "pkexec": true,
	"systemd-run": true, "script": true, "screen": true, "tmux": true, "ssh": true,
	"vi": true, "vim": true, "nano": true, "less": true, "more": true, "man": true,
	"socat": true, "nc": true, "ncat": true, "xargs": true, "flock": true,
	"nohup": true, "timeout": true, "watch": true,
}

// wrapperWords start another program: `sudo bash` is `bash`.
var wrapperWords = map[string]bool{
	"sudo": true, "doas": true, "exec": true, "nice": true, "command": true,
	"setsid": true, "stdbuf": true, "ionice": true, "strace": true, "time": true,
}

// bannedArgs may not appear anywhere in an allow-rule command: each one makes
// a program run another program.
var bannedArgs = []string{"--to-command", "core.pager", "-exec"}

// sudoValueOpts are sudo and doas options whose next word is their value,
// not the program to run (`sudo -u root -s`).
var sudoValueOpts = map[string]bool{
	"-u": true, "-g": true, "-C": true, "-D": true, "-h": true, "-p": true,
	"-r": true, "-t": true, "-T": true, "-U": true,
}

// bannedWords may not be a word of an allow-rule command anywhere (find's
// -ok and -okdir run a program after a prompt, also behind sudo).
var bannedWords = map[string]bool{"-ok": true, "-okdir": true}

func baseName(w string) string {
	if i := strings.LastIndexByte(w, '/'); i >= 0 {
		w = w[i+1:]
	}
	return strings.ToLower(strings.TrimPrefix(w, "-"))
}

// shellWord reports whether w (any path prefix is ignored, case is ignored,
// digits and dots after the name are ignored) is a shell or an interpreter.
func shellWord(w string) bool {
	n := baseName(w)
	if shellWords[n] {
		return true
	}
	return shellWords[strings.TrimRight(n, "0123456789.")]
}

// BroadCommand returns why an allow rule may not hold the command, or ""
// when it may. An allow-rule command is an exact string: no glob character
// at all. The rule is blunt on purpose: an allow rule runs with no person
// looking at the command, so a command that could start a shell, an
// interpreter or another program is refused, not analysed.
func BroadCommand(pattern string) string {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return "a command must not be empty"
	}
	if strings.ContainsAny(p, "*?[]{}") {
		return "an allow rule's command is an exact string: no \"*\" or other glob character (write each command out, or use an approve rule)"
	}
	for _, b := range bannedArgs {
		if strings.Contains(p, b) {
			return "a command must not contain " + b + " (it runs another program)"
		}
	}
	words := strings.Fields(p)
	for _, w := range words {
		if bannedWords[w] {
			return "a command must not contain " + w + " (it runs another program)"
		}
	}
	first := baseName(words[0])
	if spawnWords[first] {
		return "a command must not start with " + words[0] + " (it starts a shell or another program)"
	}
	if first == "find" {
		for _, w := range words[1:] {
			if w == "-ok" || w == "-okdir" || w == "-exec" || w == "-execdir" {
				return "find must not run a program (" + w + ")"
			}
		}
	}
	// A shell or an interpreter anywhere in the command is refused, not only
	// first: `sudo -u root bash`, `git -c x=y bash`.
	for _, w := range words {
		// An option word is not a program (`du -sh` is not `sh`), but a value
		// joined to it is checked: `rsync --rsh=/bin/sh`, `-e=bash`.
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			if i := strings.IndexByte(w, '='); i >= 0 && shellWord(w[i+1:]) {
				return "a command must not name a shell or an interpreter (" + w + ")"
			}
			continue
		}
		if shellWord(w) {
			return "a command must not name a shell or an interpreter (" + w + ")"
		}
	}
	// A wrapper runs the program that follows it: it needs one, and it may
	// not start a login shell (sudo -i, sudo -s).
	for k := 0; k < len(words) && wrapperWords[baseName(words[k])]; k++ {
		// Only the wrapper's own options, before the program it runs, are
		// checked: `sudo du -sh` and `sudo tcpdump -i eth0` are fine.
		next := -1
		for m := k + 1; m < len(words); m++ {
			w := words[m]
			if !strings.HasPrefix(w, "-") {
				next = m
				break
			}
			// sudo and doas options that take a value: skip the value.
			if sudoValueOpts[w] && (baseName(words[k]) == "sudo" || baseName(words[k]) == "doas") {
				m++
				continue
			}
			if w == "--login" || w == "--shell" {
				return "a command must not start a login shell (" + w + ")"
			}
			if !strings.HasPrefix(w, "--") && len(w) > 1 &&
				strings.ContainsAny(w[1:], "is") && (baseName(words[k]) == "sudo" || baseName(words[k]) == "doas") {
				return "a command must not start a shell through sudo or doas (" + w + ")"
			}
		}
		if next < 0 {
			return "a command must name the program that " + words[k] + " runs"
		}
		if spawnWords[baseName(words[next])] {
			return "a command must not run " + words[next] + " through " + words[k]
		}
		k = next - 1
	}
	return ""
}

// asciiLower reports whether s holds only lowercase ASCII letters, digits
// and the punctuation of host names and logins.
func asciiLower(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return false
		}
	}
	return true
}

// checkK8sWildcards refuses "*" in a k8s verb or resource list.
func checkK8sWildcards(what string, list []string) string {
	for _, x := range list {
		if strings.Contains(x, "*") {
			return what + " " + quote(x) + ": \"*\" is not allowed as a Kubernetes " + what + "; name each one"
		}
	}
	return ""
}
