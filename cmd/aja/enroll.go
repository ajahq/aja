package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ajahq/aja/internal/client"
)

// enrollPoll is how often --wait asks the server.
var enrollPoll = 5 * time.Second

// runEnroll: `aja enroll --server URL --name NAME [--description TEXT] [--label L ...] [--wait]`.
// It makes a token, writes it to ~/.aja-poc/agents/NAME/token (mode 0600) and
// asks the server to enrol the agent. A person approves it. The token is
// never printed.
func runEnroll(args []string) error {
	var serverURL, name, desc string
	var labels []string
	wait := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			serverURL = value(args, &i)
		case "--name":
			name = value(args, &i)
		case "--description":
			desc = value(args, &i)
		case "--label":
			labels = append(labels, value(args, &i))
		case "--wait":
			wait = true
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if serverURL == "" || name == "" {
		return errors.New("enroll requires --server URL and --name NAME")
	}
	if desc == "" {
		host, _ := os.Hostname()
		desc = "agent on " + host
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Hour)
	defer cancel()
	res, err := client.Enroll(ctx, nil, client.EnrollOptions{Server: serverURL, Name: name, Description: desc, Labels: labels})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "enrolment id: %s\n", res.ID)
	fmt.Fprintf(stdout, "agent: %s\n", name)
	fmt.Fprintf(stdout, "an owner must approve this on %s (Waiting to join), with a passkey\n", res.RequestPage)
	fmt.Fprintf(stdout, "token file: %s\n", res.TokenFile)
	fmt.Fprintf(stdout, "use it from now on: export AJA_TOKEN_FILE=%s\n", res.TokenFile)
	if !wait {
		fmt.Fprintln(stdout, "status: pending (add --wait to wait for the owner)")
		return nil
	}
	fmt.Fprintln(stdout, "waiting for approval ...")
	if err := client.WaitEnroll(ctx, nil, res, enrollPoll); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "approved: %s may now use its token\n", name)
	return nil
}
