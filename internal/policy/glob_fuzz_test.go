package policy

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// globToRegexp builds the equivalent regexp for a glob using the given
// character class (the regexp source for the class) and whether `*`
// matches one or more (command) or zero or more (name) characters.
func globToRegexp(pattern string, class string, oneOrMore bool) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	star := "*"
	if oneOrMore {
		star = "+"
	}
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '*' {
			b.WriteString(class)
			b.WriteString(star)
		} else {
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		panic(err)
	}
	return re
}

const commandClass = `[A-Za-z0-9._@:/=+,-]`
const nameClass = `[a-z0-9.-]`

func TestGlobMatchesRegexp(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))

	patternAlphabet := []byte("ab.-* ;")
	textAlphabet := []byte("ab.- ;A")

	randomGlob := func() string {
		n := rnd.Intn(7) // length 0-6
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = patternAlphabet[rnd.Intn(len(patternAlphabet))]
		}
		return string(buf)
	}
	randomText := func() string {
		n := rnd.Intn(9) // length 0-8
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = textAlphabet[rnd.Intn(len(textAlphabet))]
		}
		return string(buf)
	}

	cmdRe := func(p string) *regexp.Regexp { return globToRegexp(p, commandClass, true) }
	nameRe := func(p string) *regexp.Regexp { return globToRegexp(p, nameClass, false) }

	for i := 0; i < 400000; i++ {
		pattern := randomGlob()
		text := randomText()
		want := cmdRe(pattern).MatchString(text)
		if got := MatchCommand(pattern, text); got != want {
			t.Fatalf("MatchCommand(%q, %q) = %v, regexp %q = %v", pattern, text, got, cmdRe(pattern).String(), want)
		}
		want = nameRe(pattern).MatchString(text)
		if got := MatchName(pattern, text); got != want {
			t.Fatalf("MatchName(%q, %q) = %v, regexp %q = %v", pattern, text, got, nameRe(pattern).String(), want)
		}
	}
}

func TestGlobFailingCases(t *testing.T) {
	if MatchName("a*b", "ab-") {
		t.Error(`MatchName("a*b", "ab-") = true, want false`)
	}
	if MatchName("web*.prod", "web1.prodx") {
		t.Error(`MatchName("web*.prod", "web1.prodx") = true, want false`)
	}
	if MatchCommand("*b", "--b..") {
		t.Error(`MatchCommand("*b", "--b..") = true, want false`)
	}
	if MatchCommand("sudo systemctl restart *", "sudo systemctl restart nginx; rm -rf /") {
		t.Error(`MatchCommand("sudo systemctl restart *", "sudo systemctl restart nginx; rm -rf /") = true, want false`)
	}
}
