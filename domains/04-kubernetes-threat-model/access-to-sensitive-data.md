# Access to Sensitive Data

## Overview

Kubernetes clusters contain a wealth of sensitive data -- Secrets (passwords, API keys, certificates), service account tokens, configuration data, and application state stored in etcd. By default, many of these are accessible in ways that may surprise operators: Secrets are only base64-encoded (not encrypted), environment variables are visible in pod specs, and etcd stores everything in plaintext unless explicitly configured otherwise. The KCSA exam requires understanding where sensitive data resides, how it can be exposed, and what controls protect it.

## Key Topics

### Where Sensitive Data Lives in Kubernetes

```
+------------------------------------------------------------------+
|                 Sensitive Data Locations                          |
+------------------------------------------------------------------+
|                                                                  |
|  etcd                    | Pod Spec / Runtime                    |
|  - All Secrets           | - Environment variables               |
|  - All ConfigMaps        | - Mounted Secret volumes              |
|  - Service account       | - Service account tokens              |
|    tokens                | - Application logs                    |
|  - All cluster state     | - /proc filesystem                    |
|                          | - Container filesystem                |
|                          |                                       |
|  Node Filesystem         | API Server                            |
|  - kubelet credentials   | - Audit logs (may contain secrets)    |
|  - Container image       | - API responses                       |
|    layers (cached)       | - Watch events                        |
|  - Volume mounts         |                                       |
+------------------------------------------------------------------+
```

### Secrets in etcd

Kubernetes Secrets are stored in **etcd**. By default, etcd stores all data in plaintext (Secrets are base64-encoded in the API but stored as-is in etcd).

```bash
# Without encryption at rest, anyone with etcd access can read all secrets
# This is what a raw etcd read looks like:
ETCDCTL_API=3 etcdctl get /registry/secrets/default/my-secret \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key

# Output includes the plaintext secret value (after base64 encoding is stripped by etcd)
```

**Why this matters:**

- etcd backups contain all Secrets in plaintext
- Anyone with access to the etcd data directory on disk can read all Secrets
- Network access to etcd (if mTLS is misconfigured) exposes everything

### etcd Encryption at Rest

**Encryption at rest** ensures that Secrets stored in etcd are encrypted on disk. This is configured via an `EncryptionConfiguration`:

```yaml
# /etc/kubernetes/encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    - configmaps
    providers:
    # Use AES-CBC encryption (most common)
    - aescbc:
        keys:
        - name: key1
          secret: <base64-encoded-32-byte-key>
    # KMS provider for external key management (recommended for production)
    # - kms:
    #     apiVersion: v2
    #     name: my-kms-provider
    #     endpoint: unix:///var/run/kms-plugin/socket.sock
    # Identity provider must be last (allows reading unencrypted data during migration)
    - identity: {}
```

```yaml
# API server flag to enable encryption
# kube-apiserver configuration
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    - --encryption-provider-config=/etc/kubernetes/encryption-config.yaml
    volumeMounts:
    - name: encryption-config
      mountPath: /etc/kubernetes/encryption-config.yaml
      readOnly: true
  volumes:
  - name: encryption-config
    hostPath:
      path: /etc/kubernetes/encryption-config.yaml
      type: File
```

**After enabling encryption, re-encrypt existing Secrets:**

```bash
# Force re-write of all secrets to apply encryption
kubectl get secrets --all-namespaces -o json | \
  kubectl replace -f -
```

**Encryption providers (from most to least secure):**

| Provider | Description | Key Management |
|---|---|---|
| **KMS v2** | External Key Management Service (AWS KMS, GCP KMS, HashiCorp Vault) | External, rotatable |
| **aescbc** | AES-CBC with PKCS#7 padding | Local key file, manual rotation |
| **aesgcm** | AES-GCM (authenticated encryption) | Local key file, must rotate frequently |
| **secretbox** | XSalsa20 + Poly1305 | Local key file, manual rotation |
| **identity** | No encryption (plaintext) | N/A |

### RBAC for Secrets Access

Controlling who can read, list, or watch Secrets via RBAC is critical:

```yaml
# WRONG: Overly permissive -- allows reading ALL secrets in the namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: too-permissive
  namespace: production
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list", "watch"]  # Can read ALL secrets
---
# CORRECT: Restrict to specific secret names
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-secret-reader
  namespace: production
rules:
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["app-database-credentials"]  # Only this specific secret
  verbs: ["get"]  # Only get, not list or watch
```

**Dangerous RBAC patterns for secrets:**

| Permission | Risk |
|---|---|
| `secrets` with `list` verb | Attacker can enumerate all secret names in a namespace |
| `secrets` with `watch` verb | Attacker receives real-time notifications of secret changes |
| `secrets` without `resourceNames` | Access to ALL secrets in the namespace, not just specific ones |
| ClusterRole with `secrets` access | Access to secrets in ALL namespaces |
| `*` (wildcard) on resources | Implicitly includes secrets |

### Secret Management Best Practices

#### 1. Use External Secret Stores

Instead of storing secrets directly in Kubernetes, reference them from external secret management systems:

```yaml
# Using the External Secrets Operator to sync from AWS Secrets Manager
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app-secrets
  namespace: production
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: aws-secrets-manager
    kind: ClusterSecretStore
  target:
    name: app-database-credentials
    creationPolicy: Owner
  data:
  - secretKey: password
    remoteRef:
      key: production/database/password
---
# Using the Secrets Store CSI Driver to mount secrets as volumes
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: vault-secrets
  namespace: production
spec:
  provider: vault
  parameters:
    vaultAddress: "https://vault.example.com:8200"
    roleName: "app-role"
    objects: |
      - objectName: "db-password"
        secretPath: "secret/data/production/database"
        secretKey: "password"
```

#### 2. Use Projected Volumes for Service Account Tokens

Instead of the long-lived default tokens, use **bound service account tokens** with projected volumes:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  containers:
  - name: app
    image: registry.example.com/app:v1.0.0
    volumeMounts:
    - name: token
      mountPath: /var/run/secrets/tokens
      readOnly: true
  volumes:
  - name: token
    projected:
      sources:
      - serviceAccountToken:
          path: api-token
          expirationSeconds: 3600  # Token expires in 1 hour
          audience: "https://api.example.com"  # Bound to specific audience
```

#### 3. Avoid Secrets in Environment Variables

Environment variables are a common but insecure way to pass secrets to containers:

```yaml
# INSECURE: Secret as environment variable
apiVersion: v1
kind: Pod
metadata:
  name: insecure-app
spec:
  containers:
  - name: app
    image: app:latest
    env:
    - name: DB_PASSWORD
      valueFrom:
        secretKeyRef:
          name: db-credentials
          key: password
    # Problems:
    # 1. Visible via `kubectl describe pod` or `kubectl get pod -o yaml`
    # 2. Visible via /proc/<pid>/environ inside the container
    # 3. May be logged by the application or crash dump
    # 4. Inherited by child processes
```

```yaml
# SECURE: Secret mounted as a volume file
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  containers:
  - name: app
    image: app:latest
    volumeMounts:
    - name: secrets
      mountPath: /etc/secrets
      readOnly: true
  volumes:
  - name: secrets
    secret:
      secretName: db-credentials
      defaultMode: 0400  # Read-only for owner
    # Benefits:
    # 1. Not visible in pod spec (only volume reference)
    # 2. Not in /proc/<pid>/environ
    # 3. tmpfs-backed -- never written to disk on the node
    # 4. Automatically updated when the Secret changes
```

### Preventing Secret Leakage Through Logs

Application and system logs are a frequent source of accidental secret exposure:

```yaml
# Audit policy that avoids logging secret values
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
# Do NOT log secret data at the Request or RequestResponse level
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets"]
# Log everything else at Request level
- level: Request
  resources:
  - group: ""
    resources: ["*"]
```

**Common secret leakage vectors:**

- **Application logs** -- Accidentally logging database connection strings, API keys, or tokens
- **Kubernetes audit logs** -- If set to `RequestResponse` level for Secrets, the full secret content is logged
- **Error messages** -- Stack traces that include environment variable values
- **Debugging output** -- `kubectl describe pod` shows environment variables including secret references
- **CI/CD pipeline logs** -- Build logs that echo secret values

### Pod Service Account Token Exposure

Every pod gets a service account token mounted by default at `/var/run/secrets/kubernetes.io/serviceaccount/token`. This token can be used to authenticate to the API server.

```bash
# Inside any pod (by default), the service account token is accessible
cat /var/run/secrets/kubernetes.io/serviceaccount/token
# eyJhbGciOiJSUzI1NiIsImtpZCI6I...

# An attacker can use this token to query the API server
curl -sk https://kubernetes.default.svc/api/v1/namespaces \
  -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
```

**Mitigations:**

```yaml
# 1. Disable auto-mounting at the ServiceAccount level
apiVersion: v1
kind: ServiceAccount
metadata:
  name: no-api-access
  namespace: production
automountServiceAccountToken: false
---
# 2. Or disable at the Pod level
apiVersion: v1
kind: Pod
metadata:
  name: no-token-pod
spec:
  automountServiceAccountToken: false
  containers:
  - name: app
    image: app:latest
---
# 3. Use bound tokens with short TTL (Kubernetes v1.22+)
# TokenRequestProjection is enabled by default
apiVersion: v1
kind: Pod
metadata:
  name: bound-token-pod
spec:
  containers:
  - name: app
    image: app:latest
    volumeMounts:
    - name: token
      mountPath: /var/run/secrets/tokens
  volumes:
  - name: token
    projected:
      sources:
      - serviceAccountToken:
          path: token
          expirationSeconds: 600   # 10-minute TTL
          audience: my-service     # Bound to specific audience
```

### Mounted Secrets Protection

Secrets mounted as volumes need additional protection:

```yaml
# Hardened secret volume mount
apiVersion: v1
kind: Pod
metadata:
  name: protected-secrets-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
  containers:
  - name: app
    image: registry.example.com/app:v1.0.0
    securityContext:
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop:
        - ALL
    volumeMounts:
    - name: secrets
      mountPath: /etc/secrets
      readOnly: true    # Cannot modify secrets
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: secrets
    secret:
      secretName: app-secrets
      defaultMode: 0400   # Owner read-only (r--------)
  - name: tmp
    emptyDir: {}
```

**Additional protections:**

- **Read-only root filesystem** -- Prevents an attacker from writing scripts to harvest secrets
- **Non-root user** -- Reduces ability to access files owned by other users
- **Restrictive file permissions** (`0400`) -- Only the container's user can read the secret files
- **No shell access** -- Use distroless or scratch base images that do not include a shell

### Protecting Secrets at the Platform Level

```yaml
# Comprehensive secret protection checklist
# 1. Encrypt etcd at rest
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - kms:
        apiVersion: v2
        name: aws-kms
        endpoint: unix:///var/run/kms-plugin/socket.sock
    - identity: {}

---
# 2. Restrict secret access via RBAC
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-viewer
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get"]
  # Note: No "list" or "watch" to prevent enumeration

---
# 3. Audit secret access
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: Metadata     # Log who accessed secrets, but not the content
  resources:
  - group: ""
    resources: ["secrets"]
  verbs: ["get", "list", "watch"]
```

## Practice Example

**Scenario:** A security audit reveals that Secrets are stored unencrypted in etcd, multiple service accounts have broad secret access, and applications read secrets from environment variables visible in pod specs.

**Mitigation: Implement layered secret protection.**

```yaml
# Step 1: Enable etcd encryption at rest
# /etc/kubernetes/encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key-2024
          secret: bXktMzItYnl0ZS1lbmNyeXB0aW9uLWtleS1oZXJl  # 32-byte key, base64
    - identity: {}
---
# Step 2: Restrict RBAC -- only allow specific apps to read their own secrets
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-secret-access
  namespace: production
rules:
- apiGroups: [""]
  resources: ["secrets"]
  resourceNames: ["app-db-creds"]   # Scoped to one secret
  verbs: ["get"]                     # Only get, not list
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-secret-binding
  namespace: production
subjects:
- kind: ServiceAccount
  name: app-sa
  namespace: production
roleRef:
  kind: Role
  name: app-secret-access
  apiGroup: rbac.authorization.k8s.io
---
# Step 3: Mount secrets as files, not environment variables
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
  namespace: production
spec:
  serviceAccountName: app-sa
  automountServiceAccountToken: false  # No API token unless needed
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
  - name: app
    image: registry.example.com/app@sha256:verified...
    securityContext:
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop:
        - ALL
    volumeMounts:
    - name: db-creds
      mountPath: /etc/secrets/db
      readOnly: true
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: db-creds
    secret:
      secretName: app-db-creds
      defaultMode: 0400
  - name: tmp
    emptyDir: {}
```

## Key Points to Remember

- **Kubernetes Secrets are base64-encoded, not encrypted** -- base64 is not a security mechanism, and etcd encryption at rest must be explicitly enabled.
- **etcd encryption at rest** is configured via `EncryptionConfiguration`; the **KMS v2 provider** is recommended for production because it delegates key management to an external system.
- **Environment variables are insecure for secrets** -- they are visible in pod specs (`kubectl describe pod`), in `/proc/<pid>/environ`, and may be leaked in logs. Mount secrets as volume files instead.
- **RBAC for secrets** should scope access to **specific secret names** using `resourceNames` and avoid granting `list` or `watch` verbs, which allow enumeration.
- **Service account tokens are auto-mounted by default** -- disable with `automountServiceAccountToken: false` for pods that do not need API access.
- **Audit logging should use `Metadata` level for Secrets** (not `RequestResponse`) to avoid logging secret values while still tracking who accessed them.
- **External secret management** (Vault, AWS Secrets Manager, GCP Secret Manager via External Secrets Operator or Secrets Store CSI Driver) is preferred over native Kubernetes Secrets for production.

## Study Resources

- [Kubernetes Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [Good Practices for Kubernetes Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)
- [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
- [Configure a Security Context for a Pod or Container](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
- [External Secrets Operator](https://external-secrets.io/)
- [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/)

## Hands-On Practice

Labs for this topic: [../../labs/04-kubernetes-threat-model/](../../labs/04-kubernetes-threat-model/)
