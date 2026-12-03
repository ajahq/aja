// The server's connector table (docs/connectors.md): the AWS connector,
// built from the configuration at startup and on a Targets apply, and its
// health logged on the sweep tick. SSH certificates and Kubernetes access
// are issued by the server itself (server.go, k8s.go), not through a
// connector.

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/connector"
	_ "github.com/ajahq/aja/internal/connector/aws"
)

// connectors holds the server's connectors, one per configured kind: today
// only AWS, when the aws section is configured.
type connectors map[connector.Kind]connector.Connector

// buildConnectors builds the connectors from the configuration: the AWS
// connector, only when the aws section is configured.
func buildConnectors(c *config.Config) (connectors, error) {
	out := connectors{}
	if c.AWS != nil {
		awsRaw, err := json.Marshal(c.AWSSettings())
		if err != nil {
			return nil, fmt.Errorf("aws connector settings: %w", err)
		}
		awsConn, err := connector.New(connector.KindAWS, connector.Config{Settings: awsRaw})
		if err != nil {
			return nil, fmt.Errorf("aws connector: %w", err)
		}
		out[connector.KindAWS] = awsConn
	}
	return out, nil
}

// logConnectorHealth logs the connectors' health on the sweep tick. No
// endpoint: the health is logged only.
func (s *Server) logConnectorHealth() {
	s.mu.Lock()
	conns := s.connectors
	s.mu.Unlock()
	if len(conns) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(s.bg(), 30*time.Second)
	defer cancel()
	for kind, conn := range conns {
		h := conn.Health(ctx)
		s.logger().Info("connector health", "connector", kind, "ok", h.OK, "detail", h.Detail)
	}
}
