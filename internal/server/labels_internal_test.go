package server

import (
	"github.com/ajahq/aja/internal/config"
	"strings"
	"testing"
)

// A hook for approver agents gets no labels (its source info is left out too);
// a hook an admin set for people keeps them.
func TestApproverAgentHooksGetNoLabels(t *testing.T) {
	l := []string{"ci-secret-label"}
	ev := AuditEvent{Event: "requested", Agent: "assistant", AgentInst: "enrolled:enr_3f9k", Kind: "ssh",
		Labels: &l, LabelsOld: &l}
	d := &dispatcher{}
	for _, format := range []string{"json", "loki"} {
		b, err := d.bodyFor(&webhookDelivery{hook: config.Webhook{Name: "p", Format: format}}, ev)
		if err != nil || !strings.Contains(string(b), "ci-secret-label") {
			t.Errorf("%s hook for people lacks the labels: %s %v", format, b, err)
		}
		b, err = d.bodyFor(&webhookDelivery{hook: config.Webhook{Name: "a", Format: format, ApproverAgents: []string{"reviewer"}}}, ev)
		if err != nil || strings.Contains(string(b), "ci-secret-label") {
			t.Errorf("%s hook for approver agents leaks the labels: %s %v", format, b, err)
		}
	}
}
