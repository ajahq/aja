package server

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ajahq/aja/internal/grant"
)

// TestStandingChallengeVector checks the Go standing-challenge function
// against the fixed test vector (
// SHA-256("aja-poc standing v1" || 0x00 || digest || uint64_be(seconds))).
func TestStandingChallengeVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "standing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Digest          string `json:"digest"`
		StandingSeconds uint64 `json:"standing_seconds"`
		Challenge       string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(vec.Digest)
	if err != nil {
		t.Fatal(err)
	}
	got := grant.StandingChallenge(digest, vec.StandingSeconds)
	want, err := hex.DecodeString(vec.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("challenge = %x, want %x", got, want)
	}
}
