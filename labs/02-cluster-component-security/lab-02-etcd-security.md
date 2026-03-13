# Lab 02: etcd Security

## Objectives

By the end of this lab, you will be able to:

- Access etcd and understand the data it stores
- Read raw Kubernetes data directly from etcd
- Configure encryption at rest using an EncryptionConfiguration
- Verify that secrets are encrypted in etcd after applying the configuration
- Understand encryption key rotation procedures

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- Basic understanding of Kubernetes architecture and the role of etcd

## Estimated Time

35 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster

```bash
# Create a kind cluster for this lab
kind create cluster --name etcd-lab --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "etcd-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
Set kubectl context to "kind-etcd-lab"
```

### Exercise 1.2: Verify etcd Is Running

```bash
# Check that etcd is running as a static pod
kubectl get pods -n kube-system | grep etcd
```

**Expected Output:**

```
etcd-etcd-lab-control-plane   1/1     Running   0          60s
```

---

## Part 2: Accessing etcd and Viewing Raw Data

### Exercise 2.1: Examine etcd Configuration

```bash
# View the etcd pod manifest to understand its configuration
docker exec etcd-lab-control-plane cat /etc/kubernetes/manifests/etcd.yaml | \
  grep -E '^\s+- --(listen|client|peer|cert|key|trusted|data-dir)' | sort
```

**Expected Output:**

```
    - --cert-file=/etc/kubernetes/pki/etcd/server.crt
    - --client-cert-auth=true
    - --data-dir=/var/lib/etcd
    - --key-file=/etc/kubernetes/pki/etcd/server.key
    - --listen-client-urls=https://127.0.0.1:2379,https://172.18.0.2:2379
    - --listen-peer-urls=https://172.18.0.2:2380
    - --peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt
    - --peer-client-cert-auth=true
    - --peer-key-file=/etc/kubernetes/pki/etcd/peer.key
    - --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
    - --trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
```

> **Note:** etcd uses mutual TLS (mTLS) for both client and peer communication. The `--client-cert-auth=true` flag means clients must present a valid certificate to connect.

### Exercise 2.2: Create a Test Secret

```bash
# Create a secret that we will later find in etcd
kubectl create secret generic db-credentials \
  --from-literal=username=admin \
  --from-literal=password=P@ssw0rd-Super-Secret-2024

# Verify it was created
kubectl get secret db-credentials -o yaml
```

**Expected Output (abbreviated):**

```yaml
apiVersion: v1
data:
  password: UEBzc3cwcmQtU3VwZXItU2VjcmV0LTIwMjQ=
  username: YWRtaW4=
kind: Secret
metadata:
  name: db-credentials
  namespace: default
type: Opaque
```

### Exercise 2.3: Read the Secret Directly from etcd

```bash
# Access etcd directly using etcdctl from the control plane node
# We need the etcd certificates to authenticate
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/db-credentials
```

**Expected Output:**

```
/registry/secrets/default/db-credentials
k8s


v1Secret▒
▒
db-credentialsdefault"*$xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx2▒▒▒▒▒B▒z▒
kubectl-createUpdate▒v▒▒▒▒FieldsV1:▒
▒{"f:data":{".":{},"f:password":{},"f:username":{}},"f:type":{}}B
passwordP@ssw0rd-Super-Secret-2024
usernameadminOpaque"
```

> **IMPORTANT:** Notice that the password `P@ssw0rd-Super-Secret-2024` and the username `admin` are visible in **plaintext** in the raw etcd output. This is a critical security concern! Anyone with direct access to etcd can read all secrets.

### Exercise 2.4: List All Keys in etcd

```bash
# List all key prefixes stored in etcd
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry --prefix --keys-only | head -30
```

**Expected Output (abbreviated):**

```
/registry/apiregistration.k8s.io/apiservices/v1.
/registry/apiregistration.k8s.io/apiservices/v1.admissionregistration.k8s.io
/registry/apiregistration.k8s.io/apiservices/v1.apps
...
/registry/namespaces/default
/registry/namespaces/kube-node-lease
/registry/namespaces/kube-public
/registry/namespaces/kube-system
/registry/secrets/default/db-credentials
/registry/secrets/kube-system/...
...
```

### Exercise 2.5: Count All Secrets in etcd

```bash
# Count all secrets stored in etcd
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets --prefix --keys-only | grep -c '/registry/secrets'
```

**Expected Output (varies):**

```
15
```

> **Question:** Why is it critical to restrict access to etcd? What would an attacker gain with direct etcd access?
>
> *Hint: etcd stores ALL cluster state, including secrets, RBAC configurations, and service account tokens.*

---

## Part 3: Configuring Encryption at Rest

### Exercise 3.1: Create an Encryption Configuration

```bash
# Generate a random encryption key (32 bytes, base64 encoded)
ENCRYPTION_KEY=$(docker exec etcd-lab-control-plane head -c 32 /dev/urandom | base64)
echo "Generated encryption key: ${ENCRYPTION_KEY:0:10}... (truncated)"

# Create the EncryptionConfiguration
cat <<EOF > /tmp/encryption-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key1
          secret: ${ENCRYPTION_KEY}
    - identity: {}
EOF

echo "EncryptionConfiguration created"
```

**Expected Output:**

```
Generated encryption key: aBcDeFgHiJ... (truncated)
EncryptionConfiguration created
```

> **Note:** The `providers` list is ordered. The **first** provider is used for encryption. The `identity: {}` provider at the end allows the API server to still read unencrypted secrets that existed before encryption was enabled.

### Exercise 3.2: Copy the Configuration to the Control Plane

```bash
# Copy the encryption config into the control plane node
docker cp /tmp/encryption-config.yaml etcd-lab-control-plane:/etc/kubernetes/encryption-config.yaml

# Verify the file is in place
docker exec etcd-lab-control-plane cat /etc/kubernetes/encryption-config.yaml
```

### Exercise 3.3: Update the API Server to Use Encryption

```bash
# First, back up the current API server manifest
docker exec etcd-lab-control-plane cp /etc/kubernetes/manifests/kube-apiserver.yaml /etc/kubernetes/kube-apiserver.yaml.bak

# We need to add the encryption flag and volume mount to the API server manifest
# This is done by editing the static pod manifest
docker exec etcd-lab-control-plane sh -c '
# Read the current manifest
MANIFEST=/etc/kubernetes/manifests/kube-apiserver.yaml

# Add the encryption provider config flag
sed -i "/- --tls-private-key-file/a\\    - --encryption-provider-config=/etc/kubernetes/encryption-config.yaml" $MANIFEST

# Add volume mount for encryption config
sed -i "/volumeMounts:/a\\    - mountPath: /etc/kubernetes/encryption-config.yaml\n      name: encryption-config\n      readOnly: true" $MANIFEST

# Add volume for encryption config
sed -i "/volumes:/a\\  - hostPath:\n      path: /etc/kubernetes/encryption-config.yaml\n      type: File\n    name: encryption-config" $MANIFEST
'

echo "API server manifest updated. Waiting for API server to restart..."
```

### Exercise 3.4: Wait for the API Server to Restart

```bash
# The kubelet will detect the manifest change and restart the API server
# Wait for it to come back up (may take 30-60 seconds)
echo "Waiting for API server to restart..."
sleep 15

# Check if API server is back
for i in $(seq 1 12); do
  if kubectl get nodes &>/dev/null; then
    echo "API server is back online!"
    break
  fi
  echo "Still waiting... (attempt $i/12)"
  sleep 5
done

kubectl get nodes
```

**Expected Output:**

```
Waiting for API server to restart...
Still waiting... (attempt 1/12)
Still waiting... (attempt 2/12)
API server is back online!
NAME                     STATUS   ROLES           AGE   VERSION
etcd-lab-control-plane   Ready    control-plane   5m    v1.30.0
```

### Exercise 3.5: Verify Encryption Flag Is Active

```bash
# Verify the API server has the encryption flag
docker exec etcd-lab-control-plane ps aux | grep encryption-provider-config
```

**Expected Output:**

```
root       ... kube-apiserver ... --encryption-provider-config=/etc/kubernetes/encryption-config.yaml ...
```

---

## Part 4: Verifying Encryption at Rest

### Exercise 4.1: Create a New Secret (After Encryption Is Enabled)

```bash
# Create a new secret - this one should be encrypted in etcd
kubectl create secret generic encrypted-secret \
  --from-literal=api-key=my-super-secret-api-key-12345
```

### Exercise 4.2: Read the New Secret from etcd

```bash
# Read the NEW secret directly from etcd - should be encrypted
echo "=== New Secret (should be encrypted) ==="
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/encrypted-secret | hexdump -C | head -20
```

**Expected Output:**

```
00000000  2f 72 65 67 69 73 74 72  79 2f 73 65 63 72 65 74  |/registry/secret|
00000010  73 2f 64 65 66 61 75 6c  74 2f 65 6e 63 72 79 70  |s/default/encryp|
00000020  74 65 64 2d 73 65 63 72  65 74 0a 6b 38 73 3a 65  |ted-secret.k8s:e|
00000030  6e 63 3a 61 65 73 63 62  63 3a 76 31 3a 6b 65 79  |nc:aescbc:v1:key|
00000040  31 3a xx xx xx xx xx xx  xx xx xx xx xx xx xx xx  |1:...............|
00000050  xx xx xx xx xx xx xx xx  xx xx xx xx xx xx xx xx  |................|
...
```

> **Key observation:** Notice the prefix `k8s:enc:aescbc:v1:key1:` followed by encrypted binary data. This confirms the secret is encrypted with the `aescbc` provider using `key1`.

### Exercise 4.3: Compare with the Old (Unencrypted) Secret

```bash
# Read the OLD secret - created before encryption was enabled
echo "=== Old Secret (still unencrypted) ==="
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/db-credentials | hexdump -C | head -10
```

**Expected Output:**

```
00000000  2f 72 65 67 69 73 74 72  79 2f 73 65 63 72 65 74  |/registry/secret|
00000010  73 2f 64 65 66 61 75 6c  74 2f 64 62 2d 63 72 65  |s/default/db-cre|
00000020  64 65 6e 74 69 61 6c 73  0a 6b 38 73 00 0a 0c 0a  |dentials.k8s....|
00000030  02 76 31 12 06 53 65 63  72 65 74 12 xx xx xx xx  |.v1..Secret.....|
```

> **Note:** The old secret does NOT have the `k8s:enc:aescbc:v1:key1:` prefix. It starts with `k8s` followed by raw protobuf data, meaning it is stored in plaintext.

### Exercise 4.4: Encrypt All Existing Secrets

```bash
# Re-encrypt all existing secrets so they use the new encryption key
kubectl get secrets --all-namespaces -o json | \
  kubectl replace -f - 2>/dev/null

echo "All secrets have been re-encrypted."
```

### Exercise 4.5: Verify the Old Secret Is Now Encrypted

```bash
# Check the old secret again - it should now be encrypted
echo "=== Old Secret (after re-encryption) ==="
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/db-credentials | hexdump -C | head -5
```

**Expected Output:**

```
00000000  2f 72 65 67 69 73 74 72  79 2f 73 65 63 72 65 74  |/registry/secret|
00000010  73 2f 64 65 66 61 75 6c  74 2f 64 62 2d 63 72 65  |s/default/db-cre|
00000020  64 65 6e 74 69 61 6c 73  0a 6b 38 73 3a 65 6e 63  |dentials.k8s:enc|
00000030  3a 61 65 73 63 62 63 3a  76 31 3a 6b 65 79 31 3a  |:aescbc:v1:key1:|
```

The old secret now shows the `k8s:enc:aescbc:v1:key1:` prefix, confirming it has been encrypted.

### Exercise 4.6: Verify Secrets Still Work via the API

```bash
# Even though secrets are encrypted in etcd, the API server transparently decrypts them
kubectl get secret db-credentials -o jsonpath='{.data.password}' | base64 -d
echo ""
kubectl get secret encrypted-secret -o jsonpath='{.data.api-key}' | base64 -d
echo ""
```

**Expected Output:**

```
P@ssw0rd-Super-Secret-2024
my-super-secret-api-key-12345
```

> The API server handles encryption and decryption transparently. Applications and users accessing secrets through the API see no difference.

---

## Part 5: Understanding Encryption Providers

### Exercise 5.1: Compare Encryption Providers

```bash
echo "=== Kubernetes Encryption Providers ==="
echo ""
echo "Provider      | Strength | Key Length | Speed   | Notes"
echo "------------- | -------- | ---------- | ------- | -----"
echo "identity      | None     | N/A        | Fastest | No encryption (plaintext)"
echo "aescbc        | Strong   | 32 bytes   | Fast    | AES-CBC, must manage IV"
echo "aesgcm        | Strong   | 16/24/32   | Fastest | AES-GCM, authenticated encryption"
echo "secretbox     | Strong   | 32 bytes   | Fast    | XSalsa20 + Poly1305"
echo "kms v2        | Strongest| N/A        | Slower  | External KMS (recommended for production)"
echo ""
echo "Recommendation:"
echo "  - Development/Testing: aescbc or secretbox"
echo "  - Production: kms v2 (using cloud KMS like AWS KMS, GCP Cloud KMS, Azure Key Vault)"
```

---

## Challenge Exercise

### Rotate Encryption Keys

Simulate a key rotation scenario where you need to replace the current encryption key with a new one.

**Key rotation requires these steps:**

1. Generate a new key
2. Add the new key as the first entry (for encryption) while keeping the old key (for decryption)
3. Restart the API server
4. Re-encrypt all secrets with the new key
5. Remove the old key from the configuration
6. Restart the API server again

```bash
# Step 1: Generate a new encryption key
NEW_ENCRYPTION_KEY=$(docker exec etcd-lab-control-plane head -c 32 /dev/urandom | base64)
echo "New encryption key generated"

# Step 2: Read the current old key
OLD_ENCRYPTION_KEY=$(docker exec etcd-lab-control-plane grep 'secret:' /etc/kubernetes/encryption-config.yaml | awk '{print $2}')
echo "Old key retrieved"

# Step 3: Create new EncryptionConfiguration with both keys
cat <<EOF > /tmp/encryption-config-rotated.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key2
          secret: ${NEW_ENCRYPTION_KEY}
        - name: key1
          secret: ${OLD_ENCRYPTION_KEY}
    - identity: {}
EOF

echo "New config with both keys created"

# Step 4: Copy the new config to the control plane
docker cp /tmp/encryption-config-rotated.yaml etcd-lab-control-plane:/etc/kubernetes/encryption-config.yaml
echo "Config copied to control plane"

# Step 5: Restart the API server by modifying the manifest timestamp
docker exec etcd-lab-control-plane sh -c 'touch /etc/kubernetes/manifests/kube-apiserver.yaml'

echo "Waiting for API server to restart..."
sleep 15

for i in $(seq 1 12); do
  if kubectl get nodes &>/dev/null; then
    echo "API server is back online!"
    break
  fi
  echo "Still waiting... (attempt $i/12)"
  sleep 5
done

# Step 6: Re-encrypt all secrets with the new key
kubectl get secrets --all-namespaces -o json | kubectl replace -f - 2>/dev/null
echo "All secrets re-encrypted with key2"

# Step 7: Verify a secret is now encrypted with key2
echo ""
echo "=== Verifying encryption with key2 ==="
docker exec etcd-lab-control-plane etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/db-credentials | hexdump -C | head -5
```

**Expected Output:**

```
New encryption key generated
Old key retrieved
New config with both keys created
Config copied to control plane
Waiting for API server to restart...
Still waiting... (attempt 1/12)
API server is back online!
All secrets re-encrypted with key2

=== Verifying encryption with key2 ===
00000000  2f 72 65 67 69 73 74 72  79 2f 73 65 63 72 65 74  |/registry/secret|
00000010  73 2f 64 65 66 61 75 6c  74 2f 64 62 2d 63 72 65  |s/default/db-cre|
00000020  64 65 6e 74 69 61 6c 73  0a 6b 38 73 3a 65 6e 63  |dentials.k8s:enc|
00000030  3a 61 65 73 63 62 63 3a  76 31 3a 6b 65 79 32 3a  |:aescbc:v1:key2:|
```

Notice the prefix now shows `key2` instead of `key1`, confirming the secret has been re-encrypted with the new key.

```bash
# Step 8 (optional): Once all secrets are re-encrypted with key2,
# you can remove key1 from the configuration
cat <<EOF > /tmp/encryption-config-final.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
    - secrets
    providers:
    - aescbc:
        keys:
        - name: key2
          secret: ${NEW_ENCRYPTION_KEY}
    - identity: {}
EOF

docker cp /tmp/encryption-config-final.yaml etcd-lab-control-plane:/etc/kubernetes/encryption-config.yaml
docker exec etcd-lab-control-plane sh -c 'touch /etc/kubernetes/manifests/kube-apiserver.yaml'

echo "Old key removed. Key rotation complete!"
```

---

## Cleanup

```bash
# Delete secrets
kubectl delete secret db-credentials encrypted-secret --ignore-not-found

# Delete the kind cluster
kind delete cluster --name etcd-lab

# Remove temporary files
rm -f /tmp/encryption-config.yaml /tmp/encryption-config-rotated.yaml /tmp/encryption-config-final.yaml
```

---

## Summary

In this lab, you explored etcd security and encryption at rest:

| Topic                  | What You Did                                                          |
|------------------------|-----------------------------------------------------------------------|
| etcd Configuration     | Examined mTLS settings for client and peer communication              |
| Raw Data Access        | Read secrets in plaintext directly from etcd                          |
| Encryption at Rest     | Configured EncryptionConfiguration with aescbc provider               |
| Verification           | Confirmed secrets are encrypted by examining etcd data with hexdump   |
| Re-encryption          | Re-encrypted all existing secrets after enabling encryption           |
| Key Rotation           | Rotated encryption keys following the proper multi-step procedure     |

Key takeaways:

- **etcd stores all cluster state** including secrets, RBAC configurations, and tokens -- in plaintext by default
- **Encryption at rest** protects data in etcd but does NOT protect data in transit (that is handled by TLS)
- **mTLS** between the API server and etcd prevents unauthorized access to etcd
- **Key rotation** must be done carefully: add the new key first, re-encrypt, then remove the old key
- In production, use **KMS v2** integration with a cloud provider's key management service
- Restricting **physical and network access** to etcd nodes is essential

---

## Solutions

<details>
<summary>Question: Why is restricting access to etcd critical?</summary>

Direct access to etcd gives an attacker:

1. **All Kubernetes Secrets** -- including service account tokens, TLS certificates, database credentials, API keys
2. **Service Account Tokens** -- which can be used to authenticate to the API server as any service account
3. **RBAC Configuration** -- which can be modified to grant the attacker cluster-admin access
4. **Cluster State** -- complete knowledge of all workloads, services, and configurations
5. **Write Access** -- the ability to create, modify, or delete any Kubernetes resource by writing directly to etcd

Protection measures:

- Use mTLS for all etcd communication
- Restrict network access to etcd ports (2379, 2380)
- Enable encryption at rest
- Run etcd on dedicated nodes (in production)
- Back up etcd regularly and encrypt the backups
- Use firewall rules to limit which hosts can connect to etcd

</details>

<details>
<summary>Challenge: Key Rotation Step-by-Step Explanation</summary>

The key rotation process must follow this exact order to avoid data loss:

**Step 1: Add new key as first provider**

```yaml
providers:
- aescbc:
    keys:
    - name: key2    # NEW key (used for encryption)
      secret: ...
    - name: key1    # OLD key (kept for decryption)
      secret: ...
```

Why this order matters:

- The **first** key is used to **encrypt** new data
- **All** keys are tried for **decryption**
- If we removed key1 before re-encrypting, secrets encrypted with key1 would become unreadable

**Step 2: Restart API server**

- The API server must restart to load the new encryption configuration
- New secrets will be encrypted with key2
- Old secrets can still be decrypted using key1

**Step 3: Re-encrypt all secrets**

```bash
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

This reads each secret (API server decrypts it with key1 or key2) and writes it back (API server encrypts it with key2).

**Step 4: Remove old key**

- Only after ALL secrets have been re-encrypted
- If any secret was missed, it would become unreadable without key1

**Step 5: Final restart**

- API server loads the configuration with only key2
- All operations now use key2 exclusively

</details>
