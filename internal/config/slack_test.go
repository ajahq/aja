package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// slack.bot_token_file must be an absolute path to a regular file with mode
// 0600 or stricter and a token in it. The token is never in an error.
func TestValidateSlackRefusesBadTokenFile(t *testing.T) {
	dir := t.TempDir()
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("xoxb-1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("xoxb-1\n"), 0400); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"mode": loose, "empty": empty, "relative": "token", "missing": filepath.Join(dir, "none")} {
		err := validateSlack(&Slack{BotTokenFile: p})
		if err == nil {
			t.Errorf("%s: the token file was accepted", name)
		} else if strings.Contains(err.Error(), "xoxb") {
			t.Errorf("%s: the error holds the token: %v", name, err)
		}
	}
	if err := validateSlack(&Slack{BotTokenFile: good}); err != nil {
		t.Errorf("a good token file was refused: %v", err)
	}
	if err := validateSlack(nil); err != nil {
		t.Errorf("no slack block: %v", err)
	}
	c := &Config{Slack: &Slack{BotTokenFile: good}}
	if !c.SlackEnabled() || (&Config{}).SlackEnabled() || (&Config{Slack: &Slack{}}).SlackEnabled() {
		t.Errorf("SlackEnabled is wrong")
	}
}
