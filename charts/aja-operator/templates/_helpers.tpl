{{- define "aja-operator.name" -}}
{{- .Chart.Name -}}
{{- end -}}

{{- define "aja-operator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aja-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "aja-operator.labels" -}}
app.kubernetes.io/name: {{ include "aja-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- /* Fails the render, naming the value, when a required trust value is unset. */ -}}
{{- define "aja-operator.validate" -}}
{{- $t := .Values.trust -}}
{{- if not $t.cluster }}{{ fail "trust.cluster is required: set the cluster name used in signed grants (--set trust.cluster=<name>)" }}{{ end -}}
{{- if not $t.rp_id }}{{ fail "trust.rp_id is required: set the WebAuthn relying-party id, the host name of your aja site (--set trust.rp_id=<host>)" }}{{ end -}}
{{- if not $t.api_server }}{{ fail "trust.api_server is required: set the API server identity named in signed grants, https://<host>[:port] (--set trust.api_server=https://<host>)" }}{{ end -}}
{{- if not (hasPrefix "https://" $t.api_server) }}{{ fail "trust.api_server must start with https://" }}{{ end -}}
{{- if not $t.origin }}{{ fail "trust.origin is required: set the WebAuthn origin, https://<rp_id> (--set trust.origin=https://<host>)" }}{{ end -}}
{{- if not (hasPrefix "https://" $t.origin) }}{{ fail "trust.origin must start with https://: the operator refuses http origins (local testing needs TLS)" }}{{ end -}}
{{- if not $t.namespaces }}{{ fail "trust.namespaces is required: define at least one existing namespace with a ceiling (--set trust.namespaces.<ns>.pods={get,list})" }}{{ end -}}
{{- /* The operator's own rule (trust.Config.Validate): required_approvals >= 1, credential_ids unique, and at least required_approvals distinct approver names. */ -}}
{{- $req := int (default 0 $t.required_approvals) -}}
{{- if lt $req 1 }}{{ fail "trust.required_approvals must be >= 1 (the operator refuses 0)" }}{{ end -}}
{{- $names := dict -}}
{{- $creds := dict -}}
{{- range $t.approvers -}}
{{- if not (toString .name | trim) }}{{ fail "trust.approvers: every approver needs a non-empty name" }}{{ end -}}
{{- if not (toString .credential_id) }}{{ fail (printf "trust.approvers: approver %q needs a credential_id" (toString .name)) }}{{ end -}}
{{- if hasKey $creds (toString .credential_id) }}{{ fail (printf "trust.approvers: two approvers share credential_id %q (each passkey must be a separate approver)" (toString .credential_id)) }}{{ end -}}
{{- $_ := set $creds (toString .credential_id) true -}}
{{- $_ := set $names (toString .name) true -}}
{{- end -}}
{{- if gt $req (len $names) }}{{ fail (printf "trust.required_approvals is %d but trust.approvers has %d distinct approvers: add at least %d approver(s) (name, credential_id, public_key_spki, alg) in a values file, or lower trust.required_approvals" $req (len $names) $req) }}{{ end -}}
{{- end -}}

{{- define "aja-operator.clientNamespace" -}}
{{- default .Release.Namespace .Values.client.serviceAccount.namespace -}}
{{- end -}}
