package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// runCopySecrets is `aja copy-secrets --from DIR --to DIR [--also-from DIR
// --also NAME[,NAME]]`. The Helm chart runs it in the init container, so the
// init container is the same reviewed image as the server (no shell, no
// second image). Secret volumes are root-owned and the server refuses a
// secret file that is readable by group or others: the command copies each
// file of --from into --to with mode 0400, owned by the user it runs as, and
// makes the targets subdirectory, which the server container mounts a
// projected volume on (the runtime cannot make a mount point inside a
// read-only mount).
func runCopySecrets(args []string) error {
	fs := flag.NewFlagSet("copy-secrets", flag.ContinueOnError)
	from := fs.String("from", "", "directory with the secret files to copy")
	to := fs.String("to", "", "directory to copy them to (made mode 0400)")
	alsoFrom := fs.String("also-from", "", "a second source directory")
	also := fs.String("also", "", "comma separated file names to copy from --also-from")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" || *to == "" || fs.NArg() != 0 {
		return errors.New("usage: " + usages["copy-secrets"])
	}
	if err := os.MkdirAll(filepath.Join(*to, "targets"), 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(*from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		// A secret volume lists its files as links and keeps the internal
		// ..data entries with a leading dot: those are not secrets.
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		src := filepath.Join(*from, e.Name())
		st, err := os.Stat(src)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			continue
		}
		if err := copySecretFile(src, filepath.Join(*to, e.Name())); err != nil {
			return err
		}
	}
	if *also != "" {
		if *alsoFrom == "" {
			return errors.New("--also needs --also-from")
		}
		for _, n := range strings.Split(*also, ",") {
			if n == "" || n != filepath.Base(n) || strings.HasPrefix(n, ".") {
				return fmt.Errorf("--also: bad file name %q", n)
			}
			if err := copySecretFile(filepath.Join(*alsoFrom, n), filepath.Join(*to, n)); err != nil {
				return err
			}
		}
	}
	return nil
}

// copySecretFile copies src to dst with mode 0400, replacing dst.
func copySecretFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, 0o400)
}
