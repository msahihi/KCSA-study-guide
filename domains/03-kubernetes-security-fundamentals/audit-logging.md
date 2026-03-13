# Audit Logging

## Overview

Kubernetes audit logging records a chronological set of security-relevant events from the API server, documenting who did what, to which resource, and when. Audit logs are essential for security monitoring, incident investigation, compliance requirements (SOC 2, PCI DSS, HIPAA), and detecting anomalous behavior. The audit system is configured through an audit policy that determines which events to record and at what detail level, and audit backends that determine where logs are sent.

## Key Topics

### Audit Logging Architecture

Every request to the Kubernetes API server generates **audit events** at various stages of processing:

```
Client Request
     │
     ▼
┌─────────────────────────────────────────────────────┐
│                   API Server                         │
│                                                     │
│  Stage 1: RequestReceived                           │
│  ────────────────────────                           │
│  Event generated when the request is first received │
│       │                                             │
│       ▼                                             │
│  Stage 2: ResponseStarted (long-running only)       │
│  ────────────────────────────────────               │
│  Event for watch/exec when response headers sent    │
│       │                                             │
│       ▼                                             │
│  Stage 3: ResponseComplete                          │
│  ─────────────────────────                          │
│  Event when the response body is complete           │
│       │                                             │
│       ▼                                             │
│  Stage 4: Panic                                     │
│  ──────────────                                     │
│  Event generated if the API server panics           │
│                                                     │
│  ┌───────────────┐     ┌──────────────────┐         │
│  │  Log Backend  │     │ Webhook Backend  │         │
│  │  (file)       │     │ (external)       │         │
│  └───────────────┘     └──────────────────┘         │
└─────────────────────────────────────────────────────┘
```

**Audit stages:**

| Stage | Description | When Generated |
|-------|-------------|---------------|
| **RequestReceived** | Immediately after the request is received, before delegation | All requests |
| **ResponseStarted** | After response headers are sent but before the response body | Long-running requests only (watch, exec) |
| **ResponseComplete** | After the response body has been completed | All non-long-running requests |
| **Panic** | When the API server panics while processing | Error conditions |

### Audit Policy Levels

The audit policy determines **how much information** to record for each event. Four levels are available, from least to most verbose:

| Level | Description | What is Recorded |
|-------|-------------|-----------------|
| **None** | Do not log this event | Nothing |
| **Metadata** | Log request metadata only | User, timestamp, resource, verb, response code |
| **Request** | Log metadata + request body | Everything in Metadata + the request payload |
| **RequestResponse** | Log metadata + request body + response body | Everything -- most verbose, highest storage cost |

### Audit Policy Configuration

The audit policy is a YAML file that specifies rules for which events to log and at what level. Rules are evaluated in order; the first matching rule determines the audit level.

```yaml
# /etc/kubernetes/audit/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
# Omit stages to audit all stages
omitStages:
  - "RequestReceived"  # Skip the initial request stage to reduce volume

rules:
  # Rule 1: Do not log requests to certain non-resource URLs
  - level: None
    nonResourceURLs:
      - "/healthz*"
      - "/livez*"
      - "/readyz*"
      - "/metrics"

  # Rule 2: Do not log watch requests (very noisy)
  - level: None
    verbs:
      - "watch"

  # Rule 3: Do not log kube-system service account requests
  - level: None
    users:
      - "system:kube-scheduler"
      - "system:kube-controller-manager"
      - "system:apiserver"
    verbs:
      - "get"
      - "list"

  # Rule 4: Log Secret access at Metadata level only
  # (do not log request/response bodies to avoid exposing secrets in logs)
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]

  # Rule 5: Log ConfigMap and Secret changes at Request level
  - level: Request
    resources:
      - group: ""
        resources: ["configmaps"]
    verbs:
      - "create"
      - "update"
      - "patch"
      - "delete"

  # Rule 6: Log authentication-related events at RequestResponse
  - level: RequestResponse
    resources:
      - group: "authentication.k8s.io"
        resources: ["tokenreviews"]

  # Rule 7: Log RBAC changes at RequestResponse level
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources:
          - "roles"
          - "rolebindings"
          - "clusterroles"
          - "clusterrolebindings"
    verbs:
      - "create"
      - "update"
      - "patch"
      - "delete"

  # Rule 8: Log pod exec/attach at Request level
  - level: Request
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]

  # Rule 9: Log namespace operations at Metadata level
  - level: Metadata
    resources:
      - group: ""
        resources: ["namespaces"]

  # Rule 10: Catch-all -- log everything else at Metadata level
  - level: Metadata
    omitStages:
      - "RequestReceived"
```

### Audit Backends

Kubernetes supports two audit backends:

#### Log Backend (File)

Writes audit events to a JSON file on the API server node.

```bash
kube-apiserver \
  --audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml \
  --audit-log-path=/var/log/kubernetes/audit/audit.log \
  --audit-log-maxage=30 \          # Retain logs for 30 days
  --audit-log-maxbackup=10 \       # Keep 10 backup files
  --audit-log-maxsize=100 \        # Max 100 MB per file before rotation
  # ... other flags
```

**Log backend parameters:**

| Parameter | Description | Recommended Value |
|-----------|-------------|------------------|
| `--audit-log-path` | File path for audit logs | `/var/log/kubernetes/audit/audit.log` |
| `--audit-log-maxage` | Max days to retain old files | `30` |
| `--audit-log-maxbackup` | Max number of backup files | `10` |
| `--audit-log-maxsize` | Max size in MB before rotation | `100` |
| `--audit-log-format` | Format: `json` or `legacy` | `json` |

#### Webhook Backend

Sends audit events to an external webhook (SIEM, log aggregator, security platform).

```bash
kube-apiserver \
  --audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml \
  --audit-webhook-config-file=/etc/kubernetes/audit/webhook-config.yaml \
  --audit-webhook-batch-max-wait=5s \
  --audit-webhook-batch-max-size=100 \
  # ... other flags
```

```yaml
# /etc/kubernetes/audit/webhook-config.yaml
apiVersion: v1
kind: Config
clusters:
  - name: audit-webhook
    cluster:
      server: https://siem.example.com/k8s-audit
      certificate-authority: /etc/kubernetes/pki/webhook-ca.crt
users:
  - name: kube-apiserver
    user:
      client-certificate: /etc/kubernetes/pki/webhook-client.crt
      client-key: /etc/kubernetes/pki/webhook-client.key
contexts:
  - context:
      cluster: audit-webhook
      user: kube-apiserver
    name: default
current-context: default
```

**Both backends can be used simultaneously** -- write to a local file for immediate access and send to a webhook for centralized analysis.

### Audit Event Structure

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "RequestResponse",
  "auditID": "a]b1c2d3-e4f5-6789-abcd-ef0123456789",
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/production/secrets/db-credentials",
  "verb": "get",
  "user": {
    "username": "alice",
    "groups": ["developers", "system:authenticated"],
    "uid": "abc-123"
  },
  "impersonatedUser": null,
  "sourceIPs": ["10.0.1.50"],
  "userAgent": "kubectl/v1.30.0",
  "objectRef": {
    "resource": "secrets",
    "namespace": "production",
    "name": "db-credentials",
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 200
  },
  "requestReceivedTimestamp": "2024-01-15T10:30:00.000000Z",
  "stageTimestamp": "2024-01-15T10:30:00.050000Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by RoleBinding \"dev-binding\""
  }
}
```

### Important Events to Audit

For security monitoring, prioritize auditing these events:

| Event Category | Resources | Why |
|---------------|-----------|-----|
| **Secret access** | `secrets` (get, list) | Detect unauthorized secret reads |
| **RBAC changes** | `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings` | Detect privilege escalation attempts |
| **Pod exec/attach** | `pods/exec`, `pods/attach` | Detect interactive access to containers |
| **Service account token creation** | `serviceaccounts/token` | Detect token theft or creation |
| **Namespace operations** | `namespaces` (create, delete) | Detect environment manipulation |
| **Node operations** | `nodes` | Detect node compromise or manipulation |
| **Authentication failures** | 401/403 responses | Detect brute force or unauthorized access |
| **Admission webhook changes** | `mutatingwebhookconfigurations`, `validatingwebhookconfigurations` | Detect policy bypass |
| **ConfigMap/Secret modifications** | `configmaps`, `secrets` (create, update, delete) | Detect configuration tampering |
| **Privileged pod creation** | `pods` (create) | Detect security policy violations |

### Audit Log Analysis

```bash
# Find all Secret access events
jq 'select(.objectRef.resource == "secrets")' /var/log/kubernetes/audit/audit.log

# Find all failed requests (403 Forbidden)
jq 'select(.responseStatus.code == 403)' /var/log/kubernetes/audit/audit.log

# Find all exec requests into pods
jq 'select(.objectRef.resource == "pods" and .objectRef.subresource == "exec")' \
  /var/log/kubernetes/audit/audit.log

# Find RBAC modifications
jq 'select(.objectRef.resource | test("roles|rolebindings|clusterroles|clusterrolebindings")) | select(.verb | test("create|update|patch|delete"))' \
  /var/log/kubernetes/audit/audit.log

# Find all actions by a specific user
jq 'select(.user.username == "alice")' /var/log/kubernetes/audit/audit.log

# Count events by verb
jq '.verb' /var/log/kubernetes/audit/audit.log | sort | uniq -c | sort -rn
```

### Compliance Requirements

| Framework | Audit Requirements |
|-----------|-------------------|
| **SOC 2** | Log all access to sensitive data; retain logs for defined period; monitor for anomalies |
| **PCI DSS** | Record all access to cardholder data; retain logs for 1 year (3 months immediately accessible) |
| **HIPAA** | Log all access to PHI; implement access monitoring; retain for 6 years |
| **GDPR** | Log processing activities; demonstrate compliance; data subject access requests |
| **CIS Kubernetes Benchmark** | Enable audit logging; configure appropriate audit policy; ensure log integrity |

**Best practices for compliance:**

- Store audit logs in an **immutable, centralized location** (S3, GCS, or a dedicated SIEM)
- Set retention periods according to regulatory requirements
- Use **webhook backend** to stream to a SIEM for real-time alerting
- Protect audit logs from tampering (separate access controls, write-once storage)
- Regularly review and analyze audit logs

## Practice Example

**Scenario:** You need to configure comprehensive audit logging for a production cluster. The policy must: log Secret access (metadata only to avoid exposing secret values), log RBAC changes (full request and response), log pod exec commands, skip noisy health check endpoints, and send logs to both a local file and an external SIEM.

```yaml
# /etc/kubernetes/audit/production-audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - "RequestReceived"

rules:
  # Skip health and readiness probes
  - level: None
    nonResourceURLs:
      - "/healthz*"
      - "/livez*"
      - "/readyz*"

  # Skip metrics endpoint
  - level: None
    nonResourceURLs:
      - "/metrics"

  # Skip watch and list from system components
  - level: None
    users:
      - "system:kube-proxy"
      - "system:kube-scheduler"
      - "system:kube-controller-manager"
    verbs:
      - "get"
      - "watch"
      - "list"

  # Log Secret access at Metadata only (protect secret values)
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]
    omitStages:
      - "RequestReceived"

  # Log RBAC changes with full request and response
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources:
          - "roles"
          - "rolebindings"
          - "clusterroles"
          - "clusterrolebindings"
    verbs:
      - "create"
      - "update"
      - "patch"
      - "delete"

  # Log pod exec/attach with request body
  - level: Request
    resources:
      - group: ""
        resources:
          - "pods/exec"
          - "pods/attach"
          - "pods/portforward"

  # Log ServiceAccount token requests
  - level: Metadata
    resources:
      - group: ""
        resources: ["serviceaccounts/token"]

  # Log admission webhook configuration changes
  - level: RequestResponse
    resources:
      - group: "admissionregistration.k8s.io"
        resources:
          - "mutatingwebhookconfigurations"
          - "validatingwebhookconfigurations"
    verbs:
      - "create"
      - "update"
      - "patch"
      - "delete"

  # Log namespace create/delete
  - level: Metadata
    resources:
      - group: ""
        resources: ["namespaces"]
    verbs:
      - "create"
      - "delete"

  # Log node operations
  - level: Metadata
    resources:
      - group: ""
        resources: ["nodes", "nodes/status"]

  # Default catch-all: log metadata for everything else
  - level: Metadata
    omitStages:
      - "RequestReceived"
```

```bash
# API server configuration to enable both backends
kube-apiserver \
  --audit-policy-file=/etc/kubernetes/audit/production-audit-policy.yaml \
  --audit-log-path=/var/log/kubernetes/audit/audit.log \
  --audit-log-maxage=90 \
  --audit-log-maxbackup=15 \
  --audit-log-maxsize=200 \
  --audit-log-format=json \
  --audit-webhook-config-file=/etc/kubernetes/audit/webhook-config.yaml \
  --audit-webhook-batch-max-wait=5s
```

## Key Points to Remember

1. **Audit policy rules are evaluated in order** -- the first matching rule wins. Place more specific rules before general catch-all rules.

2. **Four audit levels** -- `None` (do not log), `Metadata` (log who/what/when), `Request` (metadata + request body), `RequestResponse` (metadata + request + response body). Each level includes all data from the previous level.

3. **Never log Secret content** -- use `Metadata` level for secrets to avoid exposing sensitive data in audit logs. Using `Request` or `RequestResponse` for secrets would log the actual secret values.

4. **Two backends: log and webhook** -- the log backend writes to a file on the API server node; the webhook backend sends events to an external service. Both can be active simultaneously.

5. **Audit logging is configured on the kube-apiserver** -- it requires the `--audit-policy-file` flag and at least one backend (`--audit-log-path` or `--audit-webhook-config-file`). Changes require an API server restart.

6. **Focus on high-value events** -- Secret access, RBAC changes, pod exec/attach, authentication failures (403s), and admission webhook modifications are the most security-relevant events.

7. **Compliance frameworks require audit logging** -- SOC 2, PCI DSS, HIPAA, and the CIS Kubernetes Benchmark all require audit logging to be enabled with appropriate retention and monitoring.

## Study Resources

- [Auditing - Official Documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Audit Policy](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/)
- [Kubernetes Audit Logging](https://kubernetes.io/docs/concepts/security/controlling-access/)
- [CIS Kubernetes Benchmark - Logging](https://www.cisecurity.org/benchmark/kubernetes)
- [Kubernetes API Server Audit Configuration](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/)

## Hands-On Practice

Practice exercises for Audit Logging are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
