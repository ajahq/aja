package main

import (
	"errors"
	"fmt"
	"strings"
)

// usages is the usage line of each command. --server is optional for the
// client commands: after a join it comes from the saved credential.
var usages = map[string]string{
	"server":          "aja server --config FILE",
	"request":         "aja request [--server URL] --host H --login L --ttl 15m [--command C] --reason R",
	"k8s":             "aja k8s [--server URL] --cluster C --namespace N --rule R [--rule R...] --ttl 15m --reason R   (the ttl is 10 minutes or more)\n  R is resource:verb[,verb][:name[,name]], for example pods:get,list or pods:delete:web-7d9f.\n  Only get, list and watch may leave out the name. Any other verb (delete, create, update, patch) needs a name,\n  or the server refuses it with names_required.",
	"aws":             "aja aws [--server URL] --account A --role R --action X [--action X...] --resource ARN [--resource ARN...] [--region R...] --ttl 15m --reason R [--format env|process]\n  aja aws [--server URL] --request ID [--format env|process]\n  aja aws saml-keygen --out DIR [--entity-id URL] [--days N]   make aja's SAML signing key and certificate\n  aja aws saml-metadata --config FILE                print the SAML metadata to upload to AWS",
	"rules":           "aja rules [--server URL] [--json]   (show what you may ask for)",
	"cancel":          "aja cancel [--server URL] ID   (withdraw your own request that is still waiting)",
	"mcp":             "aja mcp [--server URL]",
	"enroll":          "aja enroll --server URL --name NAME [--description TEXT] [--label L ...] [--wait]\n  (join as a normal agent: an owner approves it. Writes the token to ~/.aja-poc/agents/NAME/token, mode 0600, and never prints it.)",
	"join":            "aja join --fleet-key FILE [--pool NAME] [--server URL] [--label L]",
	"operator-values": "aja operator-values --config FILE --cluster NAME   (print the trust values for the Helm chart of aja-operator: the cluster and the passkeys that may approve; public keys only; writes nothing)",
	"keys":            "aja keys repin --config FILE --kind ssh_ca|saml   accept the key in use as the new pinned root of trust (server stopped)",
	"state":           "aja state verify --config FILE [--newer-audit FILE]   (check a state directory offline, for example after a restore; writes nothing)",
	"copy-secrets":    "aja copy-secrets --from DIR --to DIR [--also-from DIR --also NAME[,NAME]]   (the Helm init container: copy secret files, mode 0400)",
	"policy":          "aja policy check --config CONFIG [people.aja] [targets.aja] [rules.aja]\n  aja policy fmt FILE [-w]",
	"version":         "aja version",
}

// commandOrder is the order the commands are listed in.
var commandOrder = []string{"server", "request", "k8s", "aws", "rules", "cancel", "mcp", "enroll", "join", "policy", "operator-values", "state", "copy-secrets", "version"}

// usageText is the usage of every command, one block per command.
func usageText() string {
	var b strings.Builder
	b.WriteString("usage:\n")
	for _, c := range commandOrder {
		b.WriteString("  " + usages[c] + "\n")
	}
	b.WriteString("\n`aja <command> --help` shows one command.\n")
	return b.String()
}

func isHelpFlag(s string) bool { return s == "--help" || s == "-h" || s == "help" }

// helpFor handles `aja --help`, `aja help [command]` and `aja <command>
// --help`: it prints the usage to stdout and reports true. It reports false
// when the arguments ask for something else.
func helpFor(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if isHelpFlag(args[0]) {
		if len(args) > 1 {
			return true, printCommandUsage(args[1])
		}
		fmt.Fprint(stdout, usageText())
		return true, nil
	}
	if len(args) > 1 && (args[1] == "--help" || args[1] == "-h") {
		if _, ok := usages[args[0]]; ok {
			return true, printCommandUsage(args[0])
		}
	}
	return false, nil
}

func printCommandUsage(cmd string) error {
	u, ok := usages[cmd]
	if !ok {
		return fmt.Errorf("unknown subcommand %q", cmd)
	}
	fmt.Fprintln(stdout, "usage: "+u)
	return nil
}

// errUsage is the error for `aja` with no arguments.
var errUsage = errors.New(strings.TrimSpace(usageText()))
