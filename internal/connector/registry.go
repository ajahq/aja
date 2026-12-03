package connector

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

// Config is the configuration one connector is built with: the connector's
// own settings, as the server read them from its configuration file
// (docs/connectors.md). The vocabulary package does
// not interpret them; each connector package decodes the block it
// understands.
type Config struct {
	// Settings is the connector's own configuration block, as JSON.
	Settings json.RawMessage
}

// factories holds the registered connector factories, one per kind.
var (
	registryMu sync.RWMutex
	factories  = map[Kind]func(cfg Config) (Connector, error){}
)

// Register adds a connector factory. Each connector package calls it from
// an init() (docs/connectors.md).
//
// Registering a kind that is already registered is a programming error and
// panics, the way the database/sql driver registration does: two packages
// claiming one kind would leave the server with two connectors of that
// kind and no way to say which one is meant. A nil factory is refused the
// same way.
func Register(kind Kind, factory func(cfg Config) (Connector, error)) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if factory == nil {
		panic(fmt.Sprintf("connector: kind %q registered with a nil factory", kind))
	}
	if _, dup := factories[kind]; dup {
		panic(fmt.Sprintf("connector: kind %q registered twice", kind))
	}
	factories[kind] = factory
}

// Types returns the registered kinds, sorted (docs/connectors.md).
func Types() []Kind {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]Kind, 0, len(factories))
	for kind := range factories {
		out = append(out, kind)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// New builds a connector of that kind (docs/connectors.md). An unregistered kind is an error: the server has no connector for
// it.
func New(kind Kind, cfg Config) (Connector, error) {
	registryMu.RLock()
	factory, ok := factories[kind]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("connector: no connector is registered for kind %q", kind)
	}
	return factory(cfg)
}
