package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
)

const operatorValuesUsage = "aja operator-values --config FILE --cluster NAME"

// runOperatorValues is `aja operator-values --config FILE --cluster NAME`: it
// prints the trust values for the Helm chart of aja-operator (the same text as
// GET /api/targets/k8s/NAME/operator-values). It reads the state directory and
// writes nothing, so it works while the server runs and when it is stopped.
// The text has public keys only.
func runOperatorValues(args []string) error {
	fs := flag.NewFlagSet("operator-values", flag.ContinueOnError)
	fs.SetOutput(console)
	cfgPath := fs.String("config", "", "server config file")
	cluster := fs.String("cluster", "", "name of a Kubernetes cluster in operator mode")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" || *cluster == "" || fs.NArg() != 0 {
		return errors.New("usage: " + operatorValuesUsage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	in, err := operatorValuesInput(cfg, *cluster)
	if err != nil {
		return err
	}
	out, warnings, err := server.OperatorValues(in)
	switch {
	case errors.Is(err, server.ErrOperatorValuesUnknownCluster):
		return fmt.Errorf("the Targets text has no cluster %q", *cluster)
	case errors.Is(err, server.ErrOperatorValuesNotOperator):
		return fmt.Errorf("the cluster %q is not in operator mode: add mode = \"operator\" to its block in the Targets text", *cluster)
	case err != nil:
		return err
	}
	// The warnings are in the text too. They go to stderr, so a person who
	// saves the text in a file still sees them.
	for _, w := range warnings {
		fmt.Fprintln(console, "aja: "+w)
	}
	fmt.Fprint(stdout, out)
	return nil
}

// operatorValuesInput reads the compiled model and the passkeys of the
// installation of cfg.
func operatorValuesInput(cfg *config.Config, cluster string) (server.OperatorValuesInput, error) {
	var texts policy.ModelTexts
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		raw, err := os.ReadFile(cfg.ModelFile(name))
		if err != nil {
			return server.OperatorValuesInput{}, err
		}
		texts = texts.With(name, string(raw))
	}
	agents, approvers := agentsFromState(cfg)
	m, errs := policy.CompileModel(texts, policy.ModelOptions{
		Agents: agents, ApproverAgents: approvers, AWSMaxTTL: cfg.AWS.ConnectorMaxTTLSeconds(),
		CheckSecretFile: cfg.SecretFileCheck(),
	})
	if len(errs) > 0 {
		var lines []string
		for _, e := range errs {
			lines = append(lines, fmt.Sprintf("%s.aja:%d:%d: %s: %s", e.Text, e.Line, e.Col, e.Code, e.Msg))
		}
		return server.OperatorValuesInput{}, fmt.Errorf("the policy texts do not compile (aja policy check shows why):\n%s", strings.Join(lines, "\n"))
	}
	var pks passkey.PasskeyFile
	raw, err := os.ReadFile(cfg.PasskeysFile)
	switch {
	case err == nil && len(strings.TrimSpace(string(raw))) > 0:
		if err := json.Unmarshal(raw, &pks); err != nil {
			return server.OperatorValuesInput{}, fmt.Errorf("%s: %w", cfg.PasskeysFile, err)
		}
	case err != nil && !os.IsNotExist(err):
		return server.OperatorValuesInput{}, err
	}
	origin, err := cfg.Origin()
	if err != nil {
		return server.OperatorValuesInput{}, err
	}
	return server.OperatorValuesInput{
		Cluster:         cluster,
		Targets:         m.Targets,
		Policy:          m.Policy,
		Passkeys:        pks,
		BootstrapPerson: cfg.BootstrapPerson,
		RPID:            cfg.RPID,
		Origin:          origin,
	}, nil
}
