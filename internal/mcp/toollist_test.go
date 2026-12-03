// The tool list agents see: the names, the descriptions and the input
// schemas (the fields, their types and the ones a tool needs) of every tool
// the server offers. They are the ones the server has always offered, so a
// change here is a change in what agents see.

package mcp

import (
	"reflect"
	"testing"
)

func TestToolList(t *testing.T) {
	cs := newTestSession(t, &fakeMCPCli{}, &fakeK8sCli{}, fuzzApprover(t))

	want := map[string]struct {
		schema map[string]any
	}{
		"aja_ssh_request": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":        map[string]any{"type": "string"},
					"login":       map[string]any{"type": "string"},
					"ttl_minutes": map[string]any{"type": "integer"},
					"command":     map[string]any{"type": "string"},
					"reason":      map[string]any{"type": "string"},
				},
				"required": []any{"host", "login", "ttl_minutes", "reason"},
			},
		},
		"aja_ssh_wait": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer"},
				},
				"required": []any{"id"},
			},
		},
		"aja_k8s_request": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"cluster":     map[string]any{"type": "string"},
					"namespace":   map[string]any{"type": "string"},
					"rules":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"ttl_minutes": map[string]any{"type": "integer"},
					"reason":      map[string]any{"type": "string"},
				},
				"required": []any{"cluster", "namespace", "rules", "ttl_minutes", "reason"},
			},
		},
		"aja_k8s_wait": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer"},
				},
				"required": []any{"id"},
			},
		},
		"aja_pending_approvals": {
			schema: map[string]any{"type": "object"},
		},
		"aja_decide": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":       map[string]any{"type": "string"},
					"decision": map[string]any{"type": "string", "enum": []any{"approve", "deny"}},
					"digest":   map[string]any{"type": "string", "description": "The first 16 hex characters of the SHA-256 of the grant, as aja_pending_approvals shows them."},
				},
				"required": []any{"id", "decision", "digest"},
			},
		},
		"aja_request_charter": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rules":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_workers": map[string]any{"type": "integer"},
					"hours":       map[string]any{"type": "integer"},
					"reason":      map[string]any{"type": "string"},
				},
				"required": []any{"rules", "max_workers", "hours", "reason"},
			},
		},
		"aja_create_worker": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"charter_id": map[string]any{"type": "string"},
					"name":       map[string]any{"type": "string"},
				},
				"required": []any{"charter_id", "name"},
			},
		},
		"aja_revoke_charter": {
			schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"charter_id": map[string]any{"type": "string"},
				},
				"required": []any{"charter_id"},
			},
		},
	}

	tools := listTools(t, cs)
	if len(tools) != len(want) {
		t.Fatalf("the server offers %d tools, want %d", len(tools), len(want))
	}
	for _, tool := range tools {
		w, ok := want[tool.Name]
		if !ok {
			t.Fatalf("unexpected tool %q", tool.Name)
		}
		if !reflect.DeepEqual(tool.InputSchema, w.schema) {
			t.Fatalf("tool %q input schema = %#v, want %#v", tool.Name, tool.InputSchema, w.schema)
		}
	}
}
