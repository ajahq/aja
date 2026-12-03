package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
)

const stateVerifyUsage = "usage: aja state verify --config FILE [--newer-audit FILE]"

// runState is `aja state verify --config FILE`: an offline check of the state
// directory. It reads files and writes nothing. It exits non-zero when a
// problem would stop the server or make it wrong, so a restore script can
// stop on it.
func runState(args []string) error {
	if len(args) < 1 || args[0] != "verify" {
		return errors.New(stateVerifyUsage)
	}
	fs := flag.NewFlagSet("state verify", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "server config file")
	newer := fs.String("newer-audit", "", "a later copy of the audit log (before the restore, or from WORM storage): list the events the restore lost")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New(stateVerifyUsage)
	}
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	rep := server.VerifyState(c, *newer)
	for _, l := range rep.Lines {
		fmt.Fprintf(stdout, "%-4s %s\n", l.Level, l.Msg)
	}
	if rep.Failed() {
		return errors.New("the state directory has problems (see the lines marked fail)")
	}
	return nil
}
