package aws

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func TestAgentNameWithCommaRefusedAtRequestTime(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	sc := okScope()
	sc.AWS.Agent = "svc,prod"
	if err := c.Validate(sc); Code(err) != CodeForbidden {
		t.Fatalf("Validate err = %v", err)
	}
	if _, err := c.Prepare(ctxBG(), sc, time.Now()); Code(err) != CodeForbidden {
		t.Fatalf("Prepare err = %v", err)
	}
}

func TestIssuedSecretsAreRedacted(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	if _, err := issue(t, c, okScope()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(c.SecretValues(), "|")
	for _, want := range []string{sessSecret, sessToken} {
		if !strings.Contains(all, want) {
			t.Errorf("secret %q is not redacted", want)
		}
	}
}

// expand replaces every "*" of pattern with a random run of characters.
func expand(r *rand.Rand, pattern string) string {
	const alpha = "abcXYZ019:/-_*"
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '*' {
			b.WriteByte(pattern[i])
			continue
		}
		for n := r.Intn(5); n > 0; n-- {
			b.WriteByte(alpha[r.Intn(len(alpha))])
		}
	}
	return b.String()
}

func randGlob(r *rand.Rand) string {
	const alpha = "abAB:/*"
	n := 1 + r.Intn(6)
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[r.Intn(len(alpha))]
	}
	return string(b)
}

// Property: when covered(ceiling, req) is true, every expansion of the
// request's wildcards matches the ceiling glob, also case-folded.
func TestCoveredProperty(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	hits := 0
	for i := 0; i < 20000; i++ {
		ceil, req := randGlob(r), randGlob(r)
		for _, fold := range []bool{false, true} {
			if !covered([]string{ceil}, req, fold) {
				continue
			}
			hits++
			for j := 0; j < 10; j++ {
				s := expand(r, req)
				if fold {
					// Fold: IAM compares actions case-insensitively.
					s = strings.ToUpper(s)
					if !globMatch(strings.ToLower(ceil), strings.ToLower(s)) {
						t.Fatalf("fold: ceiling %q covers %q but not %q", ceil, req, s)
					}
					continue
				}
				if !globMatch(ceil, s) {
					t.Fatalf("ceiling %q covers %q but not %q", ceil, req, s)
				}
			}
		}
	}
	if hits < 100 {
		t.Fatalf("only %d covered pairs generated", hits)
	}
}

func ctxBG() context.Context { return context.Background() }

// TestIssuedSecretsArePruned: the redaction list keeps the secrets of a
// session until one hour after it ends, and no longer, so it cannot grow for
// the life of the process.
func TestIssuedSecretsArePruned(t *testing.T) {
	cs := &redactor{}
	t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 1000; i++ {
		now := t0.Add(time.Duration(i) * time.Minute)
		cs.addIssued(now, now.Add(15*time.Minute), fmt.Sprintf("secret-%d", i), fmt.Sprintf("token-%d", i))
	}
	// At minute 999 a session lives until minute (i+15+60), so about 75
	// sessions (150 values) are still listed, not 2000.
	if got := len(cs.values()); got > 160 || got < 140 {
		t.Errorf("values = %d, want about 150", got)
	}
	vals := strings.Join(cs.values(), "|")
	if !strings.Contains(vals, "secret-999|") || strings.Contains(vals, "secret-0|") {
		t.Errorf("newest session missing or oldest kept: %d values", len(cs.values()))
	}
	// A session with no expiry is kept for issuedMaxKeep.
	cs.addIssued(t0, time.Time{}, "noexp")
	cs.addIssued(t0.Add(issuedMaxKeep+time.Second), time.Time{}, "later")
	if strings.Contains(strings.Join(cs.values(), "|"), "noexp") {
		t.Error("a session with no expiry was never pruned")
	}
}
