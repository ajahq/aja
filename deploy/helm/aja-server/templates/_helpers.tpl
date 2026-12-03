{{- /* The expanded chart name: nameOverride, else the chart name. */}}
{{- define "aja-server.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- /* The full release name: fullnameOverride, else <release>-<name>; every resource is named from it. */}}
{{- define "aja-server.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "aja-server.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- /* The chart name and version, as <name>-<version>. */}}
{{- define "aja-server.chart" -}}
{{- printf "%s-%s" .Chart.Name (.Chart.Version | replace "+" "_") -}}
{{- end -}}

{{- /* The labels every resource of the chart carries. */}}
{{- define "aja-server.labels" -}}
helm.sh/chart: {{ include "aja-server.chart" . }}
{{ include "aja-server.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- /* The immutable pod selector labels; they must not change between releases. */}}
{{- define "aja-server.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aja-server.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
aja-server.image renders an image reference. Argument: a dict with "image" (the
values block with repository, tag, digest) and "default" (the tag used when the
block has none). A digest wins and the tag is then ignored: repository@digest.
*/}}
{{- define "aja-server.image" -}}
{{- $i := .image -}}
{{- if $i.digest -}}
{{- printf "%s@%s" $i.repository $i.digest -}}
{{- else -}}
{{- printf "%s:%s" $i.repository ($i.tag | default .default | required "set the image tag (or a digest)") -}}
{{- end -}}
{{- end -}}
