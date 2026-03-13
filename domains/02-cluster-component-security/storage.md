# Storage Security

## Overview

Storage in Kubernetes involves **PersistentVolumes (PVs)**, **PersistentVolumeClaims (PVCs)**, **StorageClasses**, and various volume types that provide data persistence for workloads. From a security perspective, storage is critical because it often holds sensitive application data, database contents, and configuration files. Misconfigured storage can lead to **data leakage** between workloads, **unauthorized access** to persistent data, and **exposure of secrets** through volume mounts.

Understanding storage security requires knowledge of access modes and their implications, volume encryption (both at the storage layer and through Kubernetes-managed encryption), secure handling of secrets in volumes, CSI driver security, and the risks associated with different volume types.

## Key Topics

### PersistentVolume Security

A **PersistentVolume (PV)** is a piece of storage provisioned by an administrator or dynamically by a StorageClass. PVs exist independently of pods and persist data across pod restarts.

```yaml
# PersistentVolume with security-relevant configuration
apiVersion: v1
kind: PersistentVolume
metadata:
  name: secure-pv
spec:
  capacity:
    storage: 10Gi
  accessModes:
  - ReadWriteOnce               # Only one node can mount read-write
  persistentVolumeReclaimPolicy: Delete    # Delete data when PVC is released
  storageClassName: encrypted-storage
  csi:
    driver: ebs.csi.aws.com
    volumeHandle: vol-0abc123
    fsType: ext4
  nodeAffinity:                 # Restrict to specific nodes
    required:
      nodeSelectorTerms:
      - matchExpressions:
        - key: topology.kubernetes.io/zone
          operator: In
          values:
          - us-east-1a
```

#### PersistentVolume Reclaim Policies

| Policy | Behavior | Security Implication |
|--------|----------|---------------------|
| **Retain** | PV is preserved after PVC deletion | Data persists and may be accessible to future claims; manual cleanup required |
| **Delete** | PV and underlying storage are deleted | Data is removed; safer for sensitive data but irreversible |
| **Recycle** (deprecated) | Basic scrub (`rm -rf /thevolume/*`) | **Insecure** -- simple delete may not fully erase data; deprecated |

- Use **`Delete`** for sensitive data to ensure storage is cleaned up.
- Use **`Retain`** only when you have manual processes to securely wipe data.
- Never use `Recycle` -- it is deprecated and provides inadequate data sanitization.

### StorageClass Security

A **StorageClass** defines how storage is dynamically provisioned. Security-relevant parameters include encryption, replication, and access restrictions.

```yaml
# StorageClass with encryption enabled (AWS EBS example)
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: encrypted-gp3
provisioner: ebs.csi.aws.com
parameters:
  type: gp3
  encrypted: "true"                          # Enable encryption at rest
  kmsKeyId: "arn:aws:kms:us-east-1:123:key/abc-123"  # Use a specific KMS key
reclaimPolicy: Delete
allowVolumeExpansion: true
volumeBindingMode: WaitForFirstConsumer      # Bind only when a pod uses it
```

```yaml
# StorageClass with encryption (GCP PD example)
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: encrypted-ssd
provisioner: pd.csi.storage.gke.io
parameters:
  type: pd-ssd
  disk-encryption-kms-key: projects/my-project/locations/us-central1/keyRings/my-ring/cryptoKeys/my-key
reclaimPolicy: Delete
volumeBindingMode: WaitForFirstConsumer
```

**StorageClass security best practices:**

| Practice | Description |
|----------|-------------|
| Enable encryption | Always use encrypted storage for sensitive data |
| Use customer-managed keys | Prefer KMS-managed keys over provider-default keys |
| Set `reclaimPolicy: Delete` | For sensitive data, ensure storage is deleted with the PVC |
| Use `WaitForFirstConsumer` | Prevents premature binding and supports topology constraints |
| Restrict StorageClass creation | Only admins should create StorageClasses (use RBAC) |
| Default StorageClass | Set a secure StorageClass as the default |

```bash
# Set a secure StorageClass as the default
kubectl patch storageclass encrypted-gp3 \
  -p '{"metadata": {"annotations": {"storageclass.kubernetes.io/is-default-class": "true"}}}'
```

### Volume Encryption

Volume encryption protects data at rest on the underlying storage medium.

#### Encryption Layers

```
Application Data
     |
     v
+--------------------+
| Kubernetes Secret  |  Application-level encryption (optional)
| (encrypted values) |
+--------------------+
     |
     v
+--------------------+
| etcd encryption    |  Kubernetes encryption at rest (EncryptionConfiguration)
| at rest            |
+--------------------+
     |
     v
+--------------------+
| Volume encryption  |  Storage-layer encryption (CSI driver / cloud provider)
| (CSI / cloud)      |
+--------------------+
     |
     v
+--------------------+
| Disk encryption    |  Physical/hardware encryption (LUKS, SED, cloud default)
| (OS / hardware)    |
+--------------------+
```

- **Storage-layer encryption** (via StorageClass parameters) is the most common approach.
- **LUKS encryption** can be used for on-premises storage.
- Cloud providers (AWS, GCP, Azure) support encryption by default or via KMS.

```yaml
# CSI volume with LUKS encryption (example with some CSI drivers)
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: encrypted-pvc
spec:
  accessModes:
  - ReadWriteOnce
  resources:
    requests:
      storage: 10Gi
  storageClassName: encrypted-gp3
```

### Secrets in Volumes

Kubernetes Secrets can be mounted as volumes in pods. Understanding the security implications is critical.

```yaml
# Mount a secret as a volume
apiVersion: v1
kind: Pod
metadata:
  name: app-with-secrets
spec:
  containers:
  - name: app
    image: myapp:1.0
    volumeMounts:
    - name: db-credentials
      mountPath: /etc/secrets
      readOnly: true             # IMPORTANT: Mount as read-only
  volumes:
  - name: db-credentials
    secret:
      secretName: db-credentials
      defaultMode: 0400          # Restrictive file permissions (owner read-only)
      items:                     # Mount only specific keys (not all)
      - key: username
        path: db-username
      - key: password
        path: db-password
```

**Secret volume security practices:**

| Practice | Description |
|----------|-------------|
| **`readOnly: true`** | Prevent containers from modifying the secret files |
| **`defaultMode: 0400`** | Restrictive file permissions on the mounted secret files |
| **Mount specific keys** | Use `items` to expose only the keys the container needs |
| **Avoid environment variables** | Volume mounts are more secure than `env` for secrets (env vars show in process listings and logs) |
| **Use projected volumes** | Combine secrets with service account tokens in a single mount |
| **Enable encryption at rest** | Ensure secrets are encrypted in etcd (EncryptionConfiguration) |

```yaml
# Projected volume combining secret and service account token
apiVersion: v1
kind: Pod
metadata:
  name: app-with-projected
spec:
  serviceAccountName: app-sa
  containers:
  - name: app
    image: myapp:1.0
    volumeMounts:
    - name: credentials
      mountPath: /var/run/credentials
      readOnly: true
  volumes:
  - name: credentials
    projected:
      sources:
      - secret:
          name: db-credentials
          items:
          - key: password
            path: db-password
      - serviceAccountToken:
          path: token
          expirationSeconds: 3600     # Short-lived token
          audience: my-app            # Audience-bound
```

#### Secrets vs Environment Variables

```yaml
# LESS SECURE: Secrets as environment variables
containers:
- name: app
  env:
  - name: DB_PASSWORD
    valueFrom:
      secretKeyRef:
        name: db-credentials
        key: password
# Risks:
# - Visible in `kubectl describe pod`
# - Available to all processes in the container
# - May appear in application logs or crash dumps
# - Child processes inherit environment variables

# MORE SECURE: Secrets as volume mounts
containers:
- name: app
  volumeMounts:
  - name: db-creds
    mountPath: /etc/secrets
    readOnly: true
volumes:
- name: db-creds
  secret:
    secretName: db-credentials
    defaultMode: 0400
# Benefits:
# - File permissions restrict access
# - Not visible in process listings
# - tmpfs-backed (stored in memory, not on disk)
# - Automatically updated when secret changes
```

### Access Modes and Security Implications

PersistentVolumes support different access modes that control how many nodes can mount the volume simultaneously.

| Access Mode | Short Name | Description | Security Implication |
|-------------|-----------|-------------|---------------------|
| **ReadWriteOnce** | RWO | Single node can mount read-write | Most restrictive; safest for sensitive data |
| **ReadOnlyMany** | ROX | Multiple nodes can mount read-only | Safe for shared configuration; no write risk |
| **ReadWriteMany** | RWX | Multiple nodes can mount read-write | **Highest risk** -- multiple pods can read/write; potential data corruption |
| **ReadWriteOncePod** | RWOP | Single pod can mount read-write (v1.29+ GA) | **Most restrictive** -- ensures exclusive pod access |

```yaml
# Use ReadWriteOncePod for sensitive data (exclusive access)
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: sensitive-data
spec:
  accessModes:
  - ReadWriteOncePod           # Only ONE pod can mount this volume
  resources:
    requests:
      storage: 5Gi
  storageClassName: encrypted-gp3
```

- **ReadWriteOncePod (RWOP)** is the most secure access mode -- it ensures that only a single pod in the entire cluster can mount the volume.
- Use **RWO** when RWOP is not supported by your storage provider.
- Avoid **RWX** for sensitive data unless absolutely necessary, as any pod on any node with the PVC can access the data.

### CSI Driver Security

The **Container Storage Interface (CSI)** is the standard for exposing storage systems to Kubernetes. CSI drivers run as privileged pods and have significant access to the node.

```yaml
# CSI driver security considerations
apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata:
  name: ebs.csi.aws.com
spec:
  attachRequired: true
  podInfoOnMount: true          # Passes pod info to the driver (for audit/policy)
  fsGroupPolicy: File           # CSI driver supports fsGroup
  volumeLifecycleModes:
  - Persistent
  requiresRepublish: false
  tokenRequests:                # For authentication to storage backends
  - audience: ""
    expirationSeconds: 3600
```

**CSI driver security best practices:**

| Practice | Description |
|----------|-------------|
| **Use trusted CSI drivers** | Only install CSI drivers from verified sources (e.g., kubernetes-sigs) |
| **Restrict CSI driver RBAC** | CSI drivers need privileged access -- limit their service account permissions |
| **Monitor CSI pods** | CSI driver pods run as privileged; monitor for anomalies |
| **Update CSI drivers** | Keep CSI drivers updated for security patches |
| **Validate StorageClass parameters** | Prevent users from specifying insecure parameters |
| **`podInfoOnMount`** | Enable to pass pod identity to the driver for access control |

```bash
# Verify CSI drivers installed in the cluster
kubectl get csidrivers

# Check CSI driver pods are running securely
kubectl get pods -n kube-system -l app=ebs-csi-controller
```

### Ephemeral Volumes

**Ephemeral volumes** are created and deleted with the pod. They are useful for temporary data but have security implications.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: app-with-ephemeral
spec:
  containers:
  - name: app
    image: myapp:1.0
    volumeMounts:
    - name: scratch
      mountPath: /tmp
    - name: cache
      mountPath: /var/cache
  volumes:
  # emptyDir: created when pod starts, deleted when pod terminates
  - name: scratch
    emptyDir:
      medium: Memory          # Use tmpfs (RAM) -- data never written to disk
      sizeLimit: 100Mi        # Limit size to prevent node memory exhaustion

  # Generic ephemeral volume: dynamically provisioned, deleted with pod
  - name: cache
    ephemeral:
      volumeClaimTemplate:
        spec:
          accessModes:
          - ReadWriteOnce
          resources:
            requests:
              storage: 1Gi
          storageClassName: encrypted-gp3    # Can use encrypted storage
```

**Ephemeral volume security:**

| Volume Type | Data Persistence | Security Notes |
|-------------|-----------------|----------------|
| `emptyDir` | Deleted with pod | Use `medium: Memory` for sensitive temp data (never hits disk) |
| `emptyDir` (disk-backed) | Deleted with pod | Data on disk until pod termination; may be recoverable |
| Generic ephemeral | Deleted with pod | Dynamically provisioned; supports encryption via StorageClass |
| CSI ephemeral | Deleted with pod | Driver-specific; verify driver handles cleanup securely |

### HostPath Volume Security

**hostPath** volumes mount a directory from the host node's filesystem into a pod. This is one of the **most dangerous volume types**.

```yaml
# DANGEROUS: hostPath volume
apiVersion: v1
kind: Pod
metadata:
  name: dangerous-pod
spec:
  containers:
  - name: app
    image: myapp:1.0
    volumeMounts:
    - name: host-root
      mountPath: /host
  volumes:
  - name: host-root
    hostPath:
      path: /              # Mounts the ENTIRE host filesystem!
      type: Directory
```

**hostPath security risks:**

- A pod with `hostPath: /` can **read and write the entire host filesystem**.
- Can access **other containers' data**, **kubelet credentials**, **etcd data**, and **node configuration**.
- Common in **container escape** attacks.
- **Pod Security Standards** (Baseline and Restricted) **block hostPath volumes**.
- Only use hostPath for system-level workloads (logging agents, monitoring) that genuinely need host access.

## Practice Example

**Scenario:** Create a secure storage configuration for a database workload that requires encrypted persistent storage with exclusive access.

```yaml
# Step 1: Create an encrypted StorageClass
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: db-encrypted
provisioner: ebs.csi.aws.com
parameters:
  type: gp3
  encrypted: "true"
  kmsKeyId: "arn:aws:kms:us-east-1:123456789:key/my-key-id"
reclaimPolicy: Delete
allowVolumeExpansion: true
volumeBindingMode: WaitForFirstConsumer
---
# Step 2: Create a PVC with ReadWriteOncePod
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: postgres-data
  namespace: database
spec:
  accessModes:
  - ReadWriteOncePod           # Exclusive pod access
  resources:
    requests:
      storage: 50Gi
  storageClassName: db-encrypted
---
# Step 3: Deploy the database with secure volume mounts
apiVersion: v1
kind: Pod
metadata:
  name: postgres
  namespace: database
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 999              # postgres user
    fsGroup: 999
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: postgres
    image: postgres:16
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    volumeMounts:
    - name: data
      mountPath: /var/lib/postgresql/data
    - name: db-secrets
      mountPath: /etc/postgres/secrets
      readOnly: true
    - name: tmp
      mountPath: /tmp
    - name: run
      mountPath: /var/run/postgresql
    resources:
      limits:
        cpu: "2"
        memory: "4Gi"
  volumes:
  - name: data
    persistentVolumeClaim:
      claimName: postgres-data
  - name: db-secrets
    secret:
      secretName: postgres-credentials
      defaultMode: 0400
      items:
      - key: password
        path: pg-password
  - name: tmp
    emptyDir:
      medium: Memory
      sizeLimit: 100Mi
  - name: run
    emptyDir:
      medium: Memory
      sizeLimit: 10Mi
```

```bash
# Step 4: Verify storage encryption
kubectl describe pvc postgres-data -n database
# Check that the StorageClass is db-encrypted

# Step 5: Verify the PV is encrypted
kubectl get pv $(kubectl get pvc postgres-data -n database -o jsonpath='{.spec.volumeName}') -o yaml
# Verify the CSI volume attributes include encryption

# Step 6: Verify secret mount permissions
kubectl exec -n database postgres -- ls -la /etc/postgres/secrets/
# Expected: -r-------- 1 root root ... pg-password
```

## Key Points to Remember

- **PersistentVolume reclaim policy** determines what happens to data when a PVC is deleted -- use `Delete` for sensitive data to ensure cleanup.
- **StorageClasses** should enable **encryption** by default using cloud KMS or disk-level encryption.
- **ReadWriteOncePod (RWOP)** is the most secure access mode -- it ensures exclusive pod access to a volume.
- **Secrets as volume mounts** are more secure than environment variables -- volume mounts have file permissions, are tmpfs-backed, and do not appear in process listings.
- **hostPath volumes** are extremely dangerous -- they can expose the entire host filesystem and are blocked by Baseline and Restricted Pod Security Standards.
- **CSI drivers** run as privileged pods; use only trusted, verified drivers and keep them updated.
- **Ephemeral volumes** with `medium: Memory` (tmpfs) are the safest option for temporary sensitive data because the data never touches disk.

## Study Resources

- [Persistent Volumes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/)
- [Storage Classes](https://kubernetes.io/docs/concepts/storage/storage-classes/)
- [Volumes](https://kubernetes.io/docs/concepts/storage/volumes/)
- [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [CSI Drivers](https://kubernetes.io/docs/concepts/storage/volumes/#csi)
- [Ephemeral Volumes](https://kubernetes.io/docs/concepts/storage/ephemeral-volumes/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

## Hands-On Practice

- [Lab: Pod Security Standards](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
