{{/*
Chart name (overridable).
*/}}
{{- define "node-compliance-detector.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified app name. Defaults to the chart name when the release is named after
the chart (the common case), otherwise "<release>-<chart>".
*/}}
{{- define "node-compliance-detector.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Chart label "name-version".
*/}}
{{- define "node-compliance-detector.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels applied to all resources.
*/}}
{{- define "node-compliance-detector.labels" -}}
helm.sh/chart: {{ include "node-compliance-detector.chart" . }}
{{ include "node-compliance-detector.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: node-compliance-detector
{{- end -}}

{{/*
Selector labels (stable; used in DaemonSet selectors). Each workload adds its own
app.kubernetes.io/component on top of these.
*/}}
{{- define "node-compliance-detector.selectorLabels" -}}
app.kubernetes.io/name: {{ include "node-compliance-detector.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Detector ServiceAccount name.
*/}}
{{- define "node-compliance-detector.serviceAccountName" -}}
{{- include "node-compliance-detector.fullname" . -}}
{{- end -}}

{{/*
Detector image reference (tag defaults to the chart appVersion).
*/}}
{{- define "node-compliance-detector.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{/*
Node Problem Detector resource name (DaemonSet + ServiceAccount). Kept stable so a
single NPD runs per cluster regardless of release name.
*/}}
{{- define "node-compliance-detector.npd.name" -}}
node-problem-detector
{{- end -}}
