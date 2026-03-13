# Secrets

## Overview

Kubernetes Secrets are objects designed to store and manage sensitive information such as passwords, TLS certificates, OAuth tokens, and SSH keys. By default, Secrets are stored as base64-encoded data in etcd -- which is **encoding, not encryption** -- making encryption at rest and proper access controls essential for real security. Understanding how to create, consume, protect, and manage Secrets is a core KCSA exam topic.

## Key Topics

### Secret Types

Kubernetes defines several built-in Secret types, each validated differently:

| Type | Description | Required Keys |
|------|-------------|--------------|
| `Opaque` | Generic secret (default type) | None (any key/value) |
| `kubernetes.io/tls` | TLS certificate and private key | `tls.crt`, `tls.key` |
| `kubernetes.io/dockerconfigjson` | Docker registry credentials | `.dockerconfigjson` |
| `kubernetes.io/basic-auth` | Basic authentication credentials | `username`, `password` |
| `kubernetes.io/ssh-auth` | SSH authentication credentials | `ssh-privatekey` |
| `kubernetes.io/service-account-token` | ServiceAccount token (legacy) | Auto-populated |
| `bootstrap.kubernetes.io/token` | Bootstrap token | `token-id`, `token-secret` |

#### Opaque Secrets

The most common type. Stores arbitrary key-value pairs.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: app-credentials
  namespace: production
type: Opaque
data:
  # Values must be base64 encoded
  username: YWRtaW4=          # echo -n "admin" | base64
  password: cGFzc3dvcmQxMjM=  # echo -n "password123" | base64
```

```yaml
# Using stringData for plain-text input (encoded automatically at creation)
apiVersion: v1
kind: Secret
metadata:
  name: app-credentials
  namespace: production
type: Opaque
stringData:
  username: admin
  password: password123
```

```bash
# Create a secret imperatively
kubectl create secret generic db-credentials \
  --from-literal=username=admin \
  --from-literal=password='S3cur3P@ss!' \
  -n production

# Create from files
kubectl create secret generic tls-cert \
  --from-file=cert.pem=./server.crt \
  --from-file=key.pem=./server.key \
  -n production
```

#### TLS Secrets

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: my-tls-secret
  namespace: production
type: kubernetes.io/tls
data:
  tls.crt: <base64-encoded-certificate>
  tls.key: <base64-encoded-private-key>
```

```bash
# Create a TLS secret from certificate files
kubectl create secret tls my-tls-secret \
  --cert=server.crt \
  --key=server.key \
  -n production
```

#### Docker Registry Secrets

```bash
# Create a docker-registry secret
kubectl create secret docker-registry regcred \
  --docker-server=myregistry.example.com \
  --docker-username=myuser \
  --docker-password=mypassword \
  --docker-email=user@example.com \
  -n production
```

```yaml
# Reference in a Pod spec
apiVersion: v1
kind: Pod
metadata:
  name: private-app
spec:
  imagePullSecrets:
    - name: regcred
  containers:
    - name: app
      image: myregistry.example.com/myapp:1.0
```

### How Secrets Are Stored

**Critical exam concept: base64 is NOT encryption.**

```
┌─────────────────────────────────────────────────┐
│               Default Secret Storage             │
│                                                  │
│  kubectl create secret                           │
│       │                                          │
│       ▼                                          │
│  API Server receives plain text                  │
│       │                                          │
│       ▼                                          │
│  Stored in etcd as base64-encoded data           │
│  (NOT encrypted by default!)                     │
│                                                  │
│  Anyone with etcd access can decode secrets      │
│  echo "cGFzc3dvcmQxMjM=" | base64 --decode      │
│  → password123                                   │
└─────────────────────────────────────────────────┘
```

**Default behavior:**

- Secrets are base64-encoded and stored in etcd as plain text
- Anyone with direct etcd access can read all secrets
- Anyone with `get` permission on Secrets via RBAC can read them
- Secrets are transmitted over TLS between API server and clients

### Encryption at Rest

To truly protect Secrets, you must configure **encryption at rest** on the API server:

```yaml
# /etc/kubernetes/enc/encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      # Providers are tried in order for encryption (first one is used)
      # For decryption, each provider is tried until one succeeds
      - aescbc:
          keys:
            - name: key1
              secret: <base64-encoded-32-byte-key>
      - aesgcm:
          keys:
            - name: key2
              secret: <base64-encoded-32-byte-key>
      - kms:
          apiVersion: v2
          name: my-kms-provider
          endpoint: unix:///var/run/kms-provider.sock
      - identity: {}  # Fallback: no encryption (plaintext)
```

**Encryption providers (in order of recommendation):**

| Provider | Description | Key Management |
|----------|-------------|---------------|
| **kms** (v2) | External KMS (AWS KMS, Azure Key Vault, GCP KMS, HashiCorp Vault) | External, most secure |
| **aescbc** | AES-CBC with PKCS7 padding | Local keys, good security |
| **aesgcm** | AES-GCM (requires key rotation) | Local keys, must rotate frequently |
| **secretbox** | XSalsa20 + Poly1305 | Local keys, strong encryption |
| **identity** | No encryption (plaintext/base64) | None -- NOT secure |

```bash
# Enable encryption at rest on the API server
kube-apiserver \
  --encryption-provider-config=/etc/kubernetes/enc/encryption-config.yaml \
  # ... other flags

# After enabling encryption, re-encrypt all existing secrets
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

**Important:** The `identity` provider means no encryption. If `identity` is listed first, secrets are stored in plaintext. The order of providers matters -- the first provider in the list is used for encryption of new secrets.

### Secret Access Patterns

#### 1. Environment Variables

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app-with-env-secrets
spec:
  containers:
    - name: app
      image: myapp:1.0
      env:
        # Individual key from a Secret
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef:
              name: db-credentials
              key: password
              optional: false  # Pod fails to start if secret/key doesn't exist
        - name: DB_USERNAME
          valueFrom:
            secretKeyRef:
              name: db-credentials
              key: username
      # All keys from a Secret as environment variables
      envFrom:
        - secretRef:
            name: app-credentials
            optional: false
```

**Environment variable drawbacks:**

- Secrets are visible in pod spec (via `kubectl describe pod`)
- Secrets may appear in logs if the application logs its environment
- Environment variables are **not updated** if the Secret changes (requires pod restart)
- Child processes inherit environment variables

#### 2. Volume Mounts

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app-with-volume-secrets
spec:
  containers:
    - name: app
      image: myapp:1.0
      volumeMounts:
        - name: secret-volume
          mountPath: /etc/secrets
          readOnly: true
  volumes:
    - name: secret-volume
      secret:
        secretName: app-credentials
        # Optional: set file permissions
        defaultMode: 0400
        # Optional: mount specific keys only
        items:
          - key: password
            path: db-password    # Mounted at /etc/secrets/db-password
          - key: username
            path: db-username    # Mounted at /etc/secrets/db-username
```

**Volume mount advantages over environment variables:**

- Secrets are **automatically updated** when the Secret changes (with a small delay, controlled by kubelet sync period)
- Files can have restrictive permissions (e.g., `0400`)
- Secrets are mounted as tmpfs (in-memory filesystem) -- never written to disk on the node
- Specific keys can be projected to specific file paths

#### 3. Projected Volumes (combining multiple sources)

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app-with-projected-secrets
spec:
  containers:
    - name: app
      image: myapp:1.0
      volumeMounts:
        - name: all-credentials
          mountPath: /etc/credentials
          readOnly: true
  volumes:
    - name: all-credentials
      projected:
        sources:
          - secret:
              name: db-credentials
              items:
                - key: password
                  path: db/password
          - secret:
              name: api-credentials
              items:
                - key: api-key
                  path: api/key
          - configMap:
              name: app-config
              items:
                - key: config.yaml
                  path: config.yaml
```

### External Secret Management

For production environments, secrets should often be managed externally:

#### HashiCorp Vault Integration

```yaml
# Using the External Secrets Operator with Vault
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: vault-db-credentials
  namespace: production
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: db-credentials          # Resulting K8s Secret name
    creationPolicy: Owner
  data:
    - secretKey: username
      remoteRef:
        key: secret/data/production/db
        property: username
    - secretKey: password
      remoteRef:
        key: secret/data/production/db
        property: password
---
# ClusterSecretStore for Vault
apiVersion: external-secrets.io/v1beta1
kind: ClusterSecretStore
metadata:
  name: vault-backend
spec:
  provider:
    vault:
      server: "https://vault.example.com"
      path: "secret"
      version: "v2"
      auth:
        kubernetes:
          mountPath: "kubernetes"
          role: "external-secrets"
          serviceAccountRef:
            name: external-secrets
            namespace: external-secrets
```

#### CSI Secrets Store Driver

```yaml
# Mount secrets directly from an external store as a volume
apiVersion: v1
kind: Pod
metadata:
  name: app-with-csi-secrets
spec:
  containers:
    - name: app
      image: myapp:1.0
      volumeMounts:
        - name: secrets-store
          mountPath: /mnt/secrets
          readOnly: true
  volumes:
    - name: secrets-store
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes:
          secretProviderClass: "vault-db-creds"
---
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: vault-db-creds
spec:
  provider: vault
  parameters:
    vaultAddress: "https://vault.example.com"
    roleName: "app-role"
    objects: |
      - objectName: "db-password"
        secretPath: "secret/data/production/db"
        secretKey: "password"
```

### Best Practices for Secret Management

| Practice | Description |
|----------|-------------|
| **Enable encryption at rest** | Configure EncryptionConfiguration with a strong provider (KMS, aescbc) |
| **Use RBAC to restrict access** | Limit who can `get`, `list`, or `watch` Secrets |
| **Prefer volume mounts over env vars** | Volume mounts are more secure and support auto-updates |
| **Use external secret stores** | HashiCorp Vault, AWS Secrets Manager, Azure Key Vault |
| **Rotate secrets regularly** | Implement rotation policies for all credentials |
| **Avoid secrets in Git** | Never commit Secret manifests with data to version control |
| **Disable automountServiceAccountToken** | Prevents unnecessary token exposure in pods |
| **Use short-lived credentials** | Prefer bound ServiceAccount tokens and rotating credentials |
| **Audit secret access** | Enable audit logging for Secret read operations |
| **Use `stringData` for creation only** | Avoids manual base64 encoding errors |

## Practice Example

**Scenario:** You need to set up a secure database connection for an application in the `production` namespace. The setup includes: creating the secret, configuring encryption at rest, mounting the secret securely, and restricting access via RBAC.

```yaml
# Step 1: Create the database credentials Secret
apiVersion: v1
kind: Secret
metadata:
  name: postgres-credentials
  namespace: production
  labels:
    app: webapp
    environment: production
type: Opaque
stringData:
  POSTGRES_HOST: "postgres.production.svc.cluster.local"
  POSTGRES_PORT: "5432"
  POSTGRES_DB: "appdb"
  POSTGRES_USER: "app_service"
  POSTGRES_PASSWORD: "X9#mK2$vL8nQ4pR7"
---
# Step 2: RBAC -- allow only the webapp ServiceAccount to read the secret
apiVersion: v1
kind: ServiceAccount
metadata:
  name: webapp
  namespace: production
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: postgres-secret-reader
  namespace: production
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["postgres-credentials"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: webapp-postgres-secret-binding
  namespace: production
subjects:
  - kind: ServiceAccount
    name: webapp
    namespace: production
roleRef:
  kind: Role
  name: postgres-secret-reader
  apiGroup: rbac.authorization.k8s.io
---
# Step 3: Deploy the application with volume-mounted secrets
apiVersion: apps/v1
kind: Deployment
metadata:
  name: webapp
  namespace: production
spec:
  replicas: 3
  selector:
    matchLabels:
      app: webapp
  template:
    metadata:
      labels:
        app: webapp
    spec:
      serviceAccountName: webapp
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10000
        runAsGroup: 10000
        fsGroup: 10000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: webapp
          image: myregistry/webapp:3.2.1
          ports:
            - containerPort: 8080
          volumeMounts:
            - name: db-credentials
              mountPath: /etc/db-credentials
              readOnly: true
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
      volumes:
        - name: db-credentials
          secret:
            secretName: postgres-credentials
            defaultMode: 0400
            items:
              - key: POSTGRES_PASSWORD
                path: password
              - key: POSTGRES_USER
                path: username
```

```yaml
# Step 4: Encryption at rest configuration (applied to kube-apiserver)
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key-2024-01
              secret: dGhpcyBpcyBhIDMyLWJ5dGUga2V5IGZvciBhZXM=
      - identity: {}
```

## Key Points to Remember

1. **Base64 is encoding, not encryption** -- anyone who can access the etcd database or who has RBAC `get` permission on Secrets can read them. Encryption at rest must be explicitly configured.

2. **Encryption at rest uses EncryptionConfiguration** -- the first provider in the list is used for encrypting new secrets. The `identity` provider means plaintext.

3. **Volume mounts are preferred over environment variables** -- volume-mounted secrets auto-update, use tmpfs, support file permissions, and are less likely to leak into logs.

4. **RBAC should restrict Secret access** -- use `resourceNames` to limit access to specific secrets. The built-in `view` ClusterRole intentionally excludes Secret read access.

5. **External secret managers are production best practice** -- tools like HashiCorp Vault, External Secrets Operator, and CSI Secrets Store Driver provide rotation, auditing, and centralized management.

6. **Secret data has a 1MB size limit** -- each Secret object is limited to 1 MiB of data. Plan accordingly for large certificates or multi-key secrets.

7. **After enabling encryption at rest, re-encrypt existing secrets** -- existing secrets remain in their original format until they are rewritten. Use `kubectl get secrets -A -o json | kubectl replace -f -` to re-encrypt.

## Study Resources

- [Secrets - Official Documentation](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Managing Secrets using kubectl](https://kubernetes.io/docs/tasks/configmap-secret/managing-secret-using-kubectl/)
- [Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [Using Secrets as Environment Variables](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-environment-variables)
- [Good Practices for Kubernetes Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)
- [Distribute Credentials Securely Using Secrets](https://kubernetes.io/docs/tasks/inject-data-application/distribute-credentials-secure/)

## Hands-On Practice

Practice exercises for Secrets management are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
