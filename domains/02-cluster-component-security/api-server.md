# API Server Security

## Overview

The **kube-apiserver** is the central hub of a Kubernetes cluster. Every interaction with the cluster -- whether from `kubectl`, the kubelet, controllers, or external systems -- passes through the API server. It exposes a RESTful API over HTTPS and is responsible for **authentication**, **authorization**, and **admission control** of all requests. Securing the API server is the single most important task in Kubernetes cluster hardening because compromising it means compromising the entire cluster.

The API server is a stateless component that validates and processes API requests, then persists state to etcd. It is the only component that communicates directly with etcd, making it both a critical gateway and a high-value target.

## Key Topics

### API Request Flow

Every request to the kube-apiserver passes through three security gates in order:

```
Client Request
     |
     v
+--------------------+
| 1. Authentication  |  WHO are you? (certificates, tokens, OIDC)
+--------------------+
     |
     v
+--------------------+
| 2. Authorization   |  WHAT can you do? (RBAC, ABAC, Node, Webhook)
+--------------------+
     |
     v
+--------------------+
| 3. Admission       |  SHOULD this be allowed/modified? (Validating & Mutating)
|    Control          |
+--------------------+
     |
     v
+--------------------+
| 4. Persist to etcd |
+--------------------+
```

- If **any** authentication module rejects, the request gets a `401 Unauthorized`.
- If **all** authorization modules deny, the request gets a `403 Forbidden`.
- If **any** admission controller rejects, the request is denied even if authorized.

### API Authentication

Authentication determines the identity of the requester. The API server supports multiple authentication methods that can be enabled simultaneously.

#### X.509 Client Certificates

The most common method for component-to-component communication.

```bash
# Generate a client certificate signing request
openssl genrsa -out user.key 2048
openssl req -new -key user.key -out user.csr -subj "/CN=jane/O=developers"

# API server flag to specify the CA that signs client certificates
# --client-ca-file=/etc/kubernetes/pki/ca.crt
```

- The **Common Name (CN)** is used as the username.
- The **Organization (O)** is used as the group.
- Certificates cannot be revoked individually -- you must rotate the entire CA.

#### Bearer Tokens

```bash
# Static token file (NOT recommended for production)
# --token-auth-file=/etc/kubernetes/tokens.csv

# Service account tokens (automatically mounted in pods)
# Bound service account tokens (v1.30 default) are time-limited and audience-bound
```

#### OpenID Connect (OIDC)

The recommended approach for human user authentication in production.

```bash
# API server OIDC flags
kube-apiserver \
  --oidc-issuer-url=https://accounts.example.com \
  --oidc-client-id=kubernetes \
  --oidc-username-claim=email \
  --oidc-groups-claim=groups \
  --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt
```

- Integrates with identity providers (Dex, Keycloak, Azure AD, Okta).
- Tokens are validated by the API server without calling the IdP for every request.
- Supports group claims for RBAC group bindings.

#### Anonymous Authentication

```bash
# Disable anonymous authentication (recommended)
kube-apiserver --anonymous-auth=false
```

- When enabled (default), unauthenticated requests are assigned the username `system:anonymous` and group `system:unauthenticated`.
- Some health-check endpoints require anonymous access; disable only if your environment supports it.

### API Authorization

Authorization determines what an authenticated user can do. Multiple authorization modes can be configured, and they are evaluated **in order** -- the first module to allow or deny decides.

#### RBAC (Role-Based Access Control)

The **standard and recommended** authorization mode.

```yaml
# Role: defines permissions within a namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: production
  name: pod-reader
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "watch", "list"]
---
# RoleBinding: binds the role to a user
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-pods
  namespace: production
subjects:
- kind: User
  name: jane
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
```

```yaml
# ClusterRole: defines cluster-wide permissions
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "watch", "list"]
---
# ClusterRoleBinding: binds to all namespaces
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: read-secrets-global
subjects:
- kind: Group
  name: auditors
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: secret-reader
  apiGroup: rbac.authorization.k8s.io
```

- **Role / RoleBinding** = namespace-scoped permissions.
- **ClusterRole / ClusterRoleBinding** = cluster-wide permissions.
- Always follow the **principle of least privilege**.
- Avoid binding `cluster-admin` to users or service accounts unless absolutely necessary.

#### ABAC (Attribute-Based Access Control)

```bash
# ABAC requires a policy file and API server restart for changes
kube-apiserver --authorization-mode=ABAC --authorization-policy-file=/etc/kubernetes/abac-policy.json
```

- **Not recommended** for production -- requires API server restart for policy changes.
- RBAC is preferred in all modern clusters.

#### Node Authorization

```bash
kube-apiserver --authorization-mode=Node,RBAC
```

- A special-purpose authorization mode that specifically authorizes API requests made by **kubelets**.
- Ensures kubelets can only read objects related to pods scheduled on their node.
- Always use in combination with RBAC.

#### Webhook Authorization

```bash
kube-apiserver --authorization-mode=Webhook --authorization-webhook-config-file=/etc/kubernetes/webhook-authz.yaml
```

- Delegates authorization decisions to an external HTTP service.
- Useful for integrating with external policy engines (OPA/Gatekeeper).

### Admission Controllers

Admission controllers intercept requests **after** authentication and authorization but **before** the object is persisted to etcd. They can **validate** (reject bad requests) or **mutate** (modify requests).

```bash
# Enable recommended admission controllers
kube-apiserver --enable-admission-plugins=\
  NodeRestriction,\
  PodSecurity,\
  LimitRanger,\
  ResourceQuota,\
  ServiceAccount,\
  DefaultStorageClass,\
  MutatingAdmissionWebhook,\
  ValidatingAdmissionWebhook
```

**Security-critical admission controllers:**

| Admission Controller | Type | Purpose |
|---------------------|------|---------|
| **NodeRestriction** | Validating | Limits kubelet write access to its own Node and Pod objects |
| **PodSecurity** | Validating | Enforces Pod Security Standards (Privileged/Baseline/Restricted) |
| **LimitRanger** | Mutating + Validating | Enforces resource limits per namespace |
| **ResourceQuota** | Validating | Enforces resource quotas per namespace |
| **ServiceAccount** | Mutating | Automounts service account tokens into pods |
| **AlwaysPullImages** | Mutating | Forces pods to always pull images (prevents using cached images) |

#### Validating and Mutating Admission Webhooks

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: deny-privileged-pods
webhooks:
- name: deny-privileged.example.com
  admissionReviewVersions: ["v1"]
  clientConfig:
    service:
      name: webhook-server
      namespace: webhook-system
      path: "/validate"
    caBundle: <base64-encoded-ca-cert>
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    operations: ["CREATE", "UPDATE"]
    resources: ["pods"]
  failurePolicy: Fail
  sideEffects: None
```

- **Mutating** webhooks run first (they can modify the request).
- **Validating** webhooks run second (they can only accept or reject).
- Set `failurePolicy: Fail` for security-critical webhooks (deny if webhook is unreachable).

### API Audit Logging

Audit logging records **who** did **what**, **when**, and on **which resource**.

```yaml
# /etc/kubernetes/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Log all requests to secrets at the Metadata level
  - level: Metadata
    resources:
    - group: ""
      resources: ["secrets"]

  # Log pod creation/deletion at RequestResponse level
  - level: RequestResponse
    resources:
    - group: ""
      resources: ["pods"]
    verbs: ["create", "delete"]

  # Log everything else at Request level
  - level: Request
    resources:
    - group: ""
      resources: ["configmaps", "deployments"]

  # Don't log read-only requests to certain endpoints
  - level: None
    users: ["system:kube-proxy"]
    verbs: ["watch"]
    resources:
    - group: ""
      resources: ["endpoints", "services"]
```

```bash
# Enable audit logging on the API server
kube-apiserver \
  --audit-policy-file=/etc/kubernetes/audit-policy.yaml \
  --audit-log-path=/var/log/kubernetes/audit.log \
  --audit-log-maxage=30 \
  --audit-log-maxbackup=10 \
  --audit-log-maxsize=100
```

**Audit levels (from least to most verbose):**

| Level | What is Logged |
|-------|---------------|
| `None` | Nothing |
| `Metadata` | Request metadata (user, timestamp, resource, verb) but not request/response body |
| `Request` | Metadata + request body |
| `RequestResponse` | Metadata + request body + response body |

### Encrypting API Traffic (TLS)

All communication to the API server must be over TLS.

```bash
kube-apiserver \
  --tls-cert-file=/etc/kubernetes/pki/apiserver.crt \
  --tls-private-key-file=/etc/kubernetes/pki/apiserver.key \
  --client-ca-file=/etc/kubernetes/pki/ca.crt \
  --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt \
  --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt \
  --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key \
  --kubelet-client-certificate=/etc/kubernetes/pki/apiserver-kubelet-client.crt \
  --kubelet-client-key=/etc/kubernetes/pki/apiserver-kubelet-client.key \
  --tls-min-version=VersionTLS12
```

- The API server uses **separate certificates** for different communication channels (client-facing, etcd, kubelet).
- Enforce a minimum TLS version of **1.2** or higher.
- The `--client-ca-file` flag specifies the CA used to validate client certificates.

### Critical API Server Security Flags

| Flag | Recommended Value | Purpose |
|------|------------------|---------|
| `--anonymous-auth` | `false` | Disable anonymous authentication |
| `--authorization-mode` | `Node,RBAC` | Use Node + RBAC authorization |
| `--enable-admission-plugins` | See list above | Enable security admission controllers |
| `--insecure-port` | `0` (removed in v1.24+) | Disable insecure HTTP port |
| `--profiling` | `false` | Disable profiling endpoint |
| `--audit-log-path` | `/var/log/audit.log` | Enable audit logging |
| `--tls-min-version` | `VersionTLS12` | Enforce minimum TLS version |
| `--service-account-lookup` | `true` | Verify service account tokens exist |
| `--encryption-provider-config` | Path to config | Enable encryption at rest |

## Practice Example

**Scenario:** You are hardening a new Kubernetes cluster. Configure the API server to enforce RBAC, enable audit logging for secrets, and ensure all communication uses TLS.

```bash
# Step 1: Verify API server configuration (on a kubeadm cluster)
cat /etc/kubernetes/manifests/kube-apiserver.yaml | grep -E "authorization-mode|anonymous-auth|audit|tls"
```

```yaml
# Step 2: Create an audit policy that logs all secret access
# /etc/kubernetes/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Metadata
    resources:
    - group: ""
      resources: ["secrets"]
  - level: Request
    resources:
    - group: ""
      resources: ["pods", "deployments", "services"]
  - level: None
    users: ["system:kube-scheduler", "system:kube-proxy"]
    verbs: ["get", "watch"]
```

```yaml
# Step 3: Verify API server pod spec includes security flags
# In /etc/kubernetes/manifests/kube-apiserver.yaml
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-apiserver
    - --authorization-mode=Node,RBAC
    - --anonymous-auth=false
    - --enable-admission-plugins=NodeRestriction,PodSecurity
    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml
    - --audit-log-path=/var/log/kubernetes/audit.log
    - --audit-log-maxage=30
    - --audit-log-maxbackup=10
    - --audit-log-maxsize=100
    - --tls-cert-file=/etc/kubernetes/pki/apiserver.crt
    - --tls-private-key-file=/etc/kubernetes/pki/apiserver.key
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    - --tls-min-version=VersionTLS12
    - --profiling=false
    volumeMounts:
    - mountPath: /etc/kubernetes/audit-policy.yaml
      name: audit-policy
      readOnly: true
    - mountPath: /var/log/kubernetes
      name: audit-log
```

```bash
# Step 4: Test - Verify anonymous access is denied
curl -k https://<api-server-ip>:6443/api/v1/pods
# Expected: 401 Unauthorized

# Step 5: Test - Verify audit log is being written
tail -f /var/log/kubernetes/audit.log
```

## Key Points to Remember

- The API server is the **only component that talks to etcd** -- securing it protects the entire cluster state.
- The API request flow is: **Authentication -> Authorization -> Admission Control -> Persist to etcd**.
- **RBAC** is the recommended authorization mode; always combine with **Node** authorization (`--authorization-mode=Node,RBAC`).
- **NodeRestriction** admission controller limits what kubelets can modify -- always enable it.
- **PodSecurity** admission controller enforces Pod Security Standards and replaces the deprecated PodSecurityPolicy.
- **Audit logging** is essential for forensics and compliance -- log at least `Metadata` level for secrets.
- Disable **anonymous authentication** (`--anonymous-auth=false`) and ensure **profiling** is disabled (`--profiling=false`).

## Study Resources

- [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/)
- [Authenticating](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)
- [Authorization Overview](https://kubernetes.io/docs/reference/access-authn-authz/authorization/)
- [Using RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [Using Admission Controllers](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/)
- [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [API Server](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/)

## Hands-On Practice

- [Lab: API Server Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
