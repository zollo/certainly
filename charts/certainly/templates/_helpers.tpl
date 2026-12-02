{{/* Names, labels and the image come from the zollo-app library chart (zollo/platform). */}}
{{- define "certainly.name" -}}{{ include "zollo-app.name" . }}{{- end }}
{{- define "certainly.fullname" -}}{{ include "zollo-app.fullname" . }}{{- end }}
{{- define "certainly.chart" -}}{{ include "zollo-app.chart" . }}{{- end }}
{{- define "certainly.labels" -}}{{ include "zollo-app.labels" . }}{{- end }}
{{/* Labels for one component: include "certainly.componentLabels" (list . "api") */}}
{{- define "certainly.componentLabels" -}}{{ include "zollo-app.componentLabels" . }}{{- end }}
{{/* Selector labels for one component: include "certainly.selectorLabels" (list . "api") */}}
{{- define "certainly.selectorLabels" -}}{{ include "zollo-app.selectorLabels" . }}{{- end }}
{{- define "certainly.image" -}}{{ include "zollo-app.image" (list . .Values.image.repository) }}{{- end }}

{{/*
The name of the service account the workloads should use.
*/}}
{{- define "certainly.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "certainly.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Bundled Redis resource name.
*/}}
{{- define "certainly.redis.fullname" -}}
{{- printf "%s-redis" (include "certainly.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Resolve the Redis connection URL the app should use.
When the bundled Redis is enabled, point at its in-cluster Service. Otherwise
use the externally supplied URL. May be empty when the URL is instead provided
through secretEnv / existingSecret, in which case the key is omitted from the
ConfigMap and supplied by the Secret at runtime.
*/}}
{{- define "certainly.redisUrl" -}}
{{- if .Values.redis.enabled -}}
redis://{{ include "certainly.redis.fullname" . }}:6379/0
{{- else -}}
{{- .Values.externalRedis.url -}}
{{- end -}}
{{- end }}

{{/*
Name of the ConfigMap holding non-secret CERTAINLY_* settings.
*/}}
{{- define "certainly.configMapName" -}}
{{- printf "%s-config" (include "certainly.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Name of the Secret holding sensitive CERTAINLY_* settings.
*/}}
{{- define "certainly.secretName" -}}
{{- if .Values.existingSecret -}}
{{- .Values.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "certainly.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{/* envFrom shared by the API and the worker */}}
{{- define "certainly.envFrom" -}}
- configMapRef:
    name: {{ include "certainly.configMapName" . }}
{{- if or .Values.secretEnv .Values.existingSecret }}
- secretRef:
    name: {{ include "certainly.secretName" . }}
{{- end }}
{{- end }}

{{/* Restart pods when the chart-managed config or secret changes */}}
{{- define "certainly.configChecksum" -}}
checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }}
{{- if and .Values.secretEnv (not .Values.existingSecret) }}
checksum/secret: {{ include (print $.Template.BasePath "/secret.yaml") . | sha256sum }}
{{- end }}
{{- end }}
