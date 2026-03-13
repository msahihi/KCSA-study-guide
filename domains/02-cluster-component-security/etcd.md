# Etcd Security

## Overview

**etcd** is a distributed, consistent key-value store that serves as Kubernetes' **backing store for all cluster data**. Every object in the cluster -- pods, services, secrets, configmaps, RBAC policies, and more -- is persisted in etcd. This makes etcd the single most critical data store in a Kubernetes cluster. If an attacker gains access to etcd, they have access to **every secret, every configuration, and every piece of cluster state**, including service account tokens that can be used to authenticate as any identity in the cluster.

Securing etcd requires encryption at rest, mutual TLS for all communication, strict access control, secure backups, and network isolation from other components.

## Key Topics

### Etcd Role as the Backing Store

```
+-------------------+
|  kube-apiserver   |  <-- ONLY component that talks to etcd directly
+--------+----------+
         |
    TLS (mutual)
         |
+--------v----------+
|       etcd        |
|                   |
| /registry/        |
|   /pods/          |  All Kubernetes objects stored here
|   /secrets/       |  Secrets stored in plaintext by default!
|   /configmaps/    |
|   /services/      |
|   /rbac/          |
|   ...             |
+-------------------+
```

- The **API server** is the only Kubernetes component that should communicate directly with etcd.
- All other components (kubelet, controllers, scheduler) interact with etcd **only through the API server**.
- By default, secrets are stored in etcd in **base64-encoded** format, which is **not encryption** -- anyone with etcd access can decode them.

```bash
# Demonstrate that secrets are readable from etcd (on the control plane node)
ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/my-secret

# Output will show base64-encoded (NOT encrypted) secret data
# This is why encryption at rest is critical
```

### Encrypting Etcd Data at Rest

**Encryption at rest** encrypts data before it is written to etcd, so even if the etcd storage is compromised, the data is unreadable without the encryption keys.

#### EncryptionConfiguration

```yaml
# /etc/kubernetes/encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets            # Encrypt secrets
    - configmaps         # Optionally encrypt configmaps
    providers:
    # Providers are tried in order; the FIRST is used for encryption
    # All providers are tried for decryption (supports key rotation)

    - aescbc:                          # AES-CBC encryption (recommended)
        keys:
        - name: key1
          secret: <base64-encoded-32-byte-key>

    - identity: {}                     # Fallback: no encryption (for reading old data)
```

```bash
# Generate a 32-byte random encryption key
head -c 32 /dev/urandom | base64

# Configure the API server to use encryption
kube-apiserver \
  --encryption-provider-config=/etc/kubernetes/encryption-config.yaml
```

#### Encryption Providers

| Provider | Strength | Key Management | Performance | Recommendation |
|----------|----------|---------------|-------------|----------------|
| `identity` | None (plaintext) | N/A | Fastest | **Never use alone for secrets** |
| `aescbc` | Strong (AES-256-CBC) | Local key in config | Good | Recommended for most clusters |
| `aesgcm` | Strong (AES-256-GCM) | Local key in config | Fast | Must rotate keys frequently |
| `secretbox` | Strong (XSalsa20/Poly1305) | Local key in config | Fast | Good alternative to aescbc |
| `kms` (v1) | Strongest | External KMS (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault) | Slight latency | **Recommended for production** |
| `kms` (v2) | Strongest | External KMS with improved performance | Better than v1 | **Best practice for production** |

#### KMS Provider (Recommended for Production)

```yaml
# EncryptionConfiguration with KMS v2 provider
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - kms:
        apiVersion: v2
        name: my-kms-provider
        endpoint: unix:///var/run/kms-provider.sock
        timeout: 3s
    - identity: {}
```

- **KMS v2** is the recommended approach because the encryption key is managed by an external system (AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault).
- The API server never sees the raw Data Encryption Key (DEK) -- it is envelope-encrypted by the KMS.
- Provides **audit trails** for key usage through the KMS provider.

#### Verifying Encryption at Rest

```bash
# After enabling encryption, re-encrypt all existing secrets
kubectl get secrets --all-namespaces -o json | kubectl replace -f -

# Verify a secret is encrypted in etcd
ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/my-secret | hexdump -C

# If encrypted, you should see the encryption prefix (e.g., "k8s:enc:aescbc:v1:key1:")
# instead of readable plaintext
```

#### Key Rotation

```yaml
# Step 1: Add a new key as the FIRST provider (used for new encryption)
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key2                    # New key (will be used for encryption)
          secret: <new-base64-key>
        - name: key1                    # Old key (still used for decryption)
          secret: <old-base64-key>
    - identity: {}
```

```bash
# Step 2: Restart the API server to pick up the new configuration

# Step 3: Re-encrypt all secrets with the new key
kubectl get secrets --all-namespaces -o json | kubectl replace -f -

# Step 4: After all secrets are re-encrypted, remove the old key
```

### Etcd Peer-to-Peer TLS

In multi-node etcd clusters, etcd members communicate with each other. This peer communication must be encrypted and authenticated.

```bash
# Etcd peer TLS configuration
etcd \
  --peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt \
  --peer-key-file=/etc/kubernetes/pki/etcd/peer.key \
  --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt \
  --peer-client-cert-auth=true
```

| Flag | Purpose |
|------|---------|
| `--peer-cert-file` | TLS certificate for peer communication |
| `--peer-key-file` | TLS private key for peer communication |
| `--peer-trusted-ca-file` | CA certificate to verify peer certificates |
| `--peer-client-cert-auth` | Require peers to authenticate with client certificates |

- **`--peer-client-cert-auth=true`** ensures that only etcd members with valid certificates can join the cluster.
- Without peer TLS, a rogue etcd member could join the cluster and access all data.

### Etcd Client TLS

Client-to-etcd communication (primarily from the API server) must also use mutual TLS.

```bash
# Etcd client TLS configuration
etcd \
  --cert-file=/etc/kubernetes/pki/etcd/server.crt \
  --key-file=/etc/kubernetes/pki/etcd/server.key \
  --trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt \
  --client-cert-auth=true
```

```bash
# API server configuration to connect to etcd over TLS
kube-apiserver \
  --etcd-servers=https://127.0.0.1:2379 \
  --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt \
  --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt \
  --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key
```

| Flag | Purpose |
|------|---------|
| `--cert-file` | TLS certificate for client-facing communication |
| `--key-file` | TLS private key for client-facing communication |
| `--trusted-ca-file` | CA certificate to verify client certificates |
| `--client-cert-auth` | Require clients to authenticate with certificates |

- **`--client-cert-auth=true`** ensures that only clients with valid certificates (issued by the trusted CA) can connect.
- The API server uses a separate **client certificate** (`apiserver-etcd-client.crt`) to authenticate to etcd.

### Etcd Backup Security

Etcd backups contain **all cluster data**, including secrets. They must be protected as carefully as the etcd database itself.

```bash
# Create an etcd snapshot (backup)
ETCDCTL_API=3 etcdctl snapshot save /backup/etcd-snapshot.db \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key

# Verify the snapshot
ETCDCTL_API=3 etcdctl snapshot status /backup/etcd-snapshot.db --write-table
```

**Backup security best practices:**

| Practice | Description |
|----------|-------------|
| **Encrypt backups** | Encrypt backup files at rest (use GPG, age, or filesystem encryption) |
| **Restrict access** | Set file permissions to `600` (root only) |
| **Secure storage** | Store backups in encrypted, access-controlled storage (S3 with encryption, encrypted volumes) |
| **Rotate backups** | Implement retention policies; delete old backups securely |
| **Test restores** | Regularly test backup restoration to verify integrity |
| **Audit access** | Log who creates and accesses backups |

```bash
# Encrypt the backup file
gpg --symmetric --cipher-algo AES256 /backup/etcd-snapshot.db
# Creates /backup/etcd-snapshot.db.gpg

# Set restrictive permissions
chmod 600 /backup/etcd-snapshot.db.gpg

# Securely delete the unencrypted backup
shred -u /backup/etcd-snapshot.db
```

### Access Control for Etcd

```bash
# Etcd authentication (role-based access control)
# Enable authentication
etcdctl auth enable

# Create a role with limited access
etcdctl role add kube-apiserver-role
etcdctl role grant-permission kube-apiserver-role readwrite /registry/

# Create a user for the API server
etcdctl user add kube-apiserver
etcdctl user grant-role kube-apiserver kube-apiserver-role
```

**Access control principles:**

- **Only the API server** should have etcd client credentials.
- No other Kubernetes component or user should access etcd directly.
- Use **etcd's built-in RBAC** (if needed) to further restrict which key prefixes can be accessed.
- Restrict `etcdctl` access on control plane nodes -- it should only be available to cluster administrators.

### Isolating Etcd from Other Components

```
RECOMMENDED ARCHITECTURE:

+-------------------+     +-------------------+
| Control Plane     |     | Dedicated etcd    |
| Node              |     | Node(s)           |
|                   |     |                   |
| - API Server      | TLS | - etcd only       |
| - Controller Mgr  +---->| - Isolated network|
| - Scheduler       |     | - Restricted SSH  |
|                   |     | - Disk encryption |
+-------------------+     +-------------------+
```

**Isolation best practices:**

1. **Dedicated etcd nodes**: Run etcd on separate nodes from the control plane (for production clusters).
2. **Network isolation**: Use firewall rules or network policies to restrict etcd access to only the API server.
3. **Separate network interface**: If co-located, use a dedicated network interface for etcd traffic.
4. **Disk encryption**: Encrypt the etcd data directory at the filesystem level.
5. **Restrict SSH**: Limit SSH access to etcd nodes to authorized administrators only.

```bash
# Firewall rules to restrict etcd access (example with iptables)
# Only allow the API server to connect to etcd on port 2379
iptables -A INPUT -p tcp --dport 2379 -s <api-server-ip> -j ACCEPT
iptables -A INPUT -p tcp --dport 2379 -j DROP

# Only allow etcd peers to communicate on port 2380
iptables -A INPUT -p tcp --dport 2380 -s <etcd-peer-1-ip> -j ACCEPT
iptables -A INPUT -p tcp --dport 2380 -s <etcd-peer-2-ip> -j ACCEPT
iptables -A INPUT -p tcp --dport 2380 -j DROP
```

### Etcd Ports

| Port | Protocol | Purpose | Access Required |
|------|----------|---------|----------------|
| **2379** | HTTPS | Client communication (API server -> etcd) | API server only |
| **2380** | HTTPS | Peer communication (etcd member <-> etcd member) | Etcd members only |

## Practice Example

**Scenario:** Secure an etcd installation by enabling encryption at rest, verifying TLS, and creating a secure backup.

```bash
# Step 1: Verify etcd is using TLS
ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  endpoint health

# Expected: 127.0.0.1:2379 is healthy
```

```yaml
# Step 2: Create an encryption configuration
# /etc/kubernetes/encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key1
          secret: cjBnWGF1Y0F6Vm1LZnZTV0d1U2ZKdXd0VHpoaTNCSGc=
    - identity: {}
```

```bash
# Step 3: Update the API server manifest to use encryption
# Add to /etc/kubernetes/manifests/kube-apiserver.yaml:
#   --encryption-provider-config=/etc/kubernetes/encryption-config.yaml

# Step 4: Wait for API server to restart, then re-encrypt all secrets
kubectl get secrets --all-namespaces -o json | kubectl replace -f -

# Step 5: Verify a secret is encrypted in etcd
ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/my-secret | hexdump -C | head
# Should show "k8s:enc:aescbc:v1:key1:" prefix

# Step 6: Create an encrypted backup
ETCDCTL_API=3 etcdctl snapshot save /backup/etcd-$(date +%Y%m%d).db \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key

chmod 600 /backup/etcd-$(date +%Y%m%d).db
```

## Key Points to Remember

- Etcd stores **all Kubernetes cluster state**, including secrets -- it is the highest-value target in the cluster.
- By default, secrets are stored **base64-encoded, not encrypted** -- you must configure **EncryptionConfiguration** for encryption at rest.
- Use **`aescbc`** or **KMS v2** providers for encryption at rest; the `identity` provider means no encryption.
- All etcd communication must use **mutual TLS** -- both client-to-etcd (`--client-cert-auth=true`) and peer-to-peer (`--peer-client-cert-auth=true`).
- **Only the API server** should have direct access to etcd; no other component or user should connect directly.
- Etcd **backups contain all cluster data including secrets** -- encrypt and restrict access to backup files.
- For production clusters, run etcd on **dedicated, isolated nodes** with restricted network access (ports 2379 and 2380).

## Study Resources

- [Operating etcd Clusters for Kubernetes](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/)
- [Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [Using a KMS Provider for Data Encryption](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)
- [etcd Security Model](https://etcd.io/docs/v3.5/op-guide/security/)
- [Backing Up an etcd Cluster](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/#backing-up-an-etcd-cluster)

## Hands-On Practice

- [Lab: Etcd Encryption](../../labs/02-cluster-component-security/lab-02-etcd-security.md)
