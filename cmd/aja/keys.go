package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
)

// runKeys is `aja keys repin --config FILE --kind ssh_ca|saml`: the operator
// accepts the key now in use as the new root of trust. Run it while the
// server is stopped. It writes the pin to the state file and audits it.
func runKeys(args []string) error {
	if len(args) < 1 || args[0] != "repin" {
		return errors.New("usage: aja keys repin --config FILE --kind ssh_ca|saml")
	}
	fs := flag.NewFlagSet("keys repin", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "server config file")
	kind := fs.String("kind", "", "ssh_ca or saml")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *cfgPath == "" || *kind == "" {
		return errors.New("usage: aja keys repin --config FILE --kind ssh_ca|saml")
	}
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	fp, err := server.RepinKey(c, *kind)
	if err != nil {
		return err
	}
	fmt.Printf("pinned %s: %s\nStart the server. Make every host trust the new key before you do.\n", *kind, fp)
	return nil
}
