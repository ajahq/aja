package connector

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// TestRegisterAndTypes checks that a registered kind shows up in the
// registry and that the kinds come back sorted
// (docs/connectors.md).
func TestRegisterAndTypes(t *testing.T) {
	withRegistry(t, func() {
		Register(Kind("zebra"), func(cfg Config) (Connector, error) { return &fakeConnector{}, nil })
		Register(Kind("alpha"), func(cfg Config) (Connector, error) { return &fakeConnector{}, nil })

		got := Types()
		want := []Kind{Kind("alpha"), Kind("zebra")}
		if len(got) != len(want) {
			t.Fatalf("Types() = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("Types() = %v, want %v", got, want)
			}
		}
	})
}

// TestNewBuildsTheRegisteredConnector checks that New builds the connector
// the factory makes and passes it the configuration
// (docs/connectors.md).
func TestNewBuildsTheRegisteredConnector(t *testing.T) {
	withRegistry(t, func() {
		settings := json.RawMessage(`{"host":"web1"}`)
		Register(Kind("fake"), func(cfg Config) (Connector, error) {
			if string(cfg.Settings) != string(settings) {
				t.Errorf("the factory got the settings %s, want %s", cfg.Settings, settings)
			}
			return &fakeConnector{kind: Kind("fake")}, nil
		})

		c, err := New(Kind("fake"), Config{Settings: settings})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if c == nil {
			t.Fatal("New returned no connector")
		}
		if c.Kind() != Kind("fake") {
			t.Fatalf("the connector's kind is %q, want %q", c.Kind(), Kind("fake"))
		}
	})
}

// TestNewRefusesAnUnknownKind checks that a kind with no registered
// factory is an error and not a connector
// (docs/connectors.md).
func TestNewRefusesAnUnknownKind(t *testing.T) {
	withRegistry(t, func() {
		c, err := New(Kind("nosuch"), Config{})
		if err == nil {
			t.Fatal("New returned no error for an unknown kind")
		}
		if c != nil {
			t.Fatalf("New returned a connector for an unknown kind: %v", c)
		}
	})
}

// TestRegisterRefusesADuplicateKind checks the duplicate-kind check: two
// packages claiming one kind is a programming error
// (docs/connectors.md).
func TestRegisterRefusesADuplicateKind(t *testing.T) {
	withRegistry(t, func() {
		Register(Kind("dup"), func(cfg Config) (Connector, error) { return &fakeConnector{}, nil })

		defer func() {
			if recover() == nil {
				t.Fatal("registering the same kind twice did not panic")
			}
		}()
		Register(Kind("dup"), func(cfg Config) (Connector, error) { return &fakeConnector{}, nil })
	})
}

// withRegistry runs f with an empty registry and puts the previous one
// back afterwards: the registry is package state, and one test's kinds
// must not be another test's.
func withRegistry(t *testing.T, f func()) {
	t.Helper()
	registryMu.Lock()
	saved := factories
	factories = map[Kind]func(cfg Config) (Connector, error){}
	registryMu.Unlock()
	defer func() {
		registryMu.Lock()
		factories = saved
		registryMu.Unlock()
	}()
	f()
}

// fakeConnector is a connector that does nothing, for the registry tests.
// It also shows that the interface of docs/connectors.md
// is implementable.
type fakeConnector struct {
	kind Kind
}

var _ Connector = &fakeConnector{}

func (c *fakeConnector) Kind() Kind { return c.kind }

func (c *fakeConnector) Ceiling() Ceiling { return nil }

func (c *fakeConnector) Validate(scope Scope) error { return nil }

func (c *fakeConnector) Prepare(ctx context.Context, scope Scope, now time.Time) (Prepared, error) {
	return Prepared{}, nil
}

func (c *fakeConnector) Issue(ctx context.Context, scope Scope, p Prepared, d Delivery, lease Lease, now time.Time) (Issued, error) {
	return Issued{}, nil
}

func (c *fakeConnector) Revoke(ctx context.Context, lease Lease) error { return ErrNotRevocable }

func (c *fakeConnector) Cleanup(ctx context.Context, lease Lease) error { return nil }

func (c *fakeConnector) Health(ctx context.Context) Health { return Health{OK: true} }

func (c *fakeConnector) AuditFields(lease Lease) map[string]string { return nil }

func (c *fakeConnector) SecretValues() []string { return nil }
