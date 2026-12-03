package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ajahq/aja/internal/config"
	awsconn "github.com/ajahq/aja/internal/connector/aws"
)

// runSAMLKeygen is `aja aws saml-keygen --out DIR`: it writes saml.key (mode
// 0600) and saml.crt (a self-signed certificate valid --days (default 730) whose common
// name is the entity id) so that deployers need no openssl. It never overwrites.
func runSAMLKeygen(args []string) error {
	var out, entityID string
	days := 730
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--out":
			out = value(args, &i)
		case "--days":
			d, err := strconv.Atoi(value(args, &i))
			if err != nil || d < 1 || d > 3650 {
				return errors.New("--days must be a number from 1 to 3650")
			}
			days = d
		case "--entity-id":
			entityID = value(args, &i)
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if out == "" {
		return errors.New("saml-keygen requires --out DIR")
	}
	if entityID == "" {
		entityID = "aja"
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	now := time.Now().UTC()
	keyPEM, certPEM, err := awsconn.GenerateSAMLKey(entityID, now.Add(-time.Hour), now.AddDate(0, 0, days))
	if err != nil {
		return err
	}
	keyPath, certPath := filepath.Join(out, "saml.key"), filepath.Join(out, "saml.crt")
	if err := writeNew(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(certPath, certPEM, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (mode 0600) and %s (valid %d days)\n", keyPath, certPath, days)
	fmt.Fprintln(stdout, "set aws.saml.signing_key_file and aws.saml.certificate_file to these, then run: aja aws saml-metadata --config FILE")
	return nil
}

// writeNew creates path with mode, failing if it exists.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// runSAMLMetadata is `aja aws saml-metadata --config FILE`: it prints the same
// document as GET /aws/saml/metadata.xml. Only the certificate is read.
func runSAMLMetadata(args []string) error {
	var configPath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			configPath = value(args, &i)
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	if configPath == "" {
		return errors.New("saml-metadata requires --config FILE")
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	s := cfg.AWSSettings()
	if s == nil {
		return errors.New("the configuration has no aws section")
	}
	doc, err := awsconn.MetadataFromCertFile(s.SAML.EntityID, s.SAML.CertificateFile)
	if err != nil {
		return err
	}
	_, err = stdout.Write(doc)
	return err
}
