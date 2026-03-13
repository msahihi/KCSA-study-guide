# Controller Manager Security

## Overview

The **kube-controller-manager** runs a set of controllers that regulate the state of the cluster. Each controller is a control loop that watches the shared state of the cluster through the API server and makes changes to move the current state toward the desired state. From a security perspective, the controller manager is significant because it manages **service account token generation**, **namespace lifecycle**, **certificate signing**, and other operations that directly impact the cluster's security posture.

Because the controller manager has broad permissions to create and manage resources across the cluster, it must be configured with the principle of least privilege and proper credential management to prevent privilege escalation.

## Key Topics

### Role of the Controller Manager

The kube-controller-manager bundles multiple controllers into a single binary:

```
kube-controller-manager
  |
  +-- ServiceAccount Controller     (creates default SA + tokens)
  +-- Namespace Controller          (lifecycle of namespaces)
  +-- Node Controller               (monitors node health)
  +-- Deployment Controller         (manages ReplicaSets)
  +-- ReplicaSet Controller         (ensures pod replicas)
  +-- Job Controller                (manages Job completions)
  +-- EndpointSlice Controller      (manages service endpoints)
  +-- Certificate Signing Controller (approves CSRs)
  +-- ... and many more
```

### Security-Relevant Controllers

#### ServiceAccount Controller

The ServiceAccount controller is one of the most security-critical controllers. It:

- **Creates a default ServiceAccount** in every new namespace.
- Manages the lifecycle of **service account tokens** (bound tokens in v1.30).
- Works with the **TokenRequest API** to issue time-limited, audience-bound tokens.

```yaml
# Default service account created automatically in every namespace
apiVersion: v1
kind: ServiceAccount
metadata:
  name: default
  namespace: my-namespace
automountServiceAccountToken: true  # Consider setting to false for security
```

**Security implications:**

- Every pod gets a service account token mounted by default, which can be used to authenticate to the API server.
- **Best practice:** Set `automountServiceAccountToken: false` on service accounts that do not need API access.

```yaml
# Restrict the default service account
apiVersion: v1
kind: ServiceAccount
metadata:
  name: default
  namespace: production
automountServiceAccountToken: false
```

#### Namespace Controller

- Handles the deletion of namespaces and all resources within them.
- When a namespace is deleted, the controller ensures **all resources** (pods, secrets, RBAC bindings) are cleaned up.
- A compromised namespace controller could prevent cleanup of sensitive resources.

#### Certificate Signing Request (CSR) Controller

- Processes **CertificateSigningRequest** resources.
- Automatically approves CSRs from kubelets for TLS bootstrapping (when configured).
- Must be carefully configured to prevent unauthorized certificate issuance.

```bash
# Verify CSR approval policies
kubectl get csr
kubectl describe csr <csr-name>
```

### Controller Manager Security Flags

#### Using Dedicated Service Account Credentials

```bash
# RECOMMENDED: Each controller uses its own service account
kube-controller-manager \
  --use-service-account-credentials=true \
  --service-account-private-key-file=/etc/kubernetes/pki/sa.key
```

When `--use-service-account-credentials=true`:

- Each controller runs with its **own service account** (e.g., `system:controller:deployment-controller`).
- This implements **least privilege** -- each controller only has the permissions it needs.
- Without this flag, all controllers share the controller manager's credentials, which have broad access.

**Per-controller service accounts created:**

| Controller | Service Account |
|-----------|----------------|
| Deployment | `system:controller:deployment-controller` |
| ReplicaSet | `system:controller:replicaset-controller` |
| ServiceAccount | `system:controller:service-account-controller` |
| Namespace | `system:controller:namespace-controller` |
| Job | `system:controller:job-controller` |
| Node | `system:controller:node-controller` |

#### Service Account Key Management

```bash
kube-controller-manager \
  --service-account-private-key-file=/etc/kubernetes/pki/sa.key \
  --root-ca-file=/etc/kubernetes/pki/ca.crt
```

- `--service-account-private-key-file`: The private key used to **sign** service account tokens.
- The corresponding public key must be configured on the API server with `--service-account-key-file`.
- **Protect this key** -- anyone with access to it can forge service account tokens.
- `--root-ca-file`: The CA certificate that is included in service account token secrets, used by pods to verify the API server's TLS certificate.

### TLS Configuration

```bash
kube-controller-manager \
  --tls-cert-file=/etc/kubernetes/pki/controller-manager.crt \
  --tls-private-key-file=/etc/kubernetes/pki/controller-manager.key \
  --kubeconfig=/etc/kubernetes/controller-manager.conf \
  --authentication-kubeconfig=/etc/kubernetes/controller-manager.conf \
  --authorization-kubeconfig=/etc/kubernetes/controller-manager.conf
```

- The controller manager communicates with the API server over **TLS**.
- The `--kubeconfig` file contains the credentials (client certificate) used to authenticate to the API server.
- The `--authentication-kubeconfig` and `--authorization-kubeconfig` flags configure how the controller manager's own endpoints are secured.

### Least Privilege for Controllers

The controller manager should follow least privilege principles:

```bash
# Additional security flags
kube-controller-manager \
  --profiling=false \                              # Disable profiling
  --use-service-account-credentials=true \         # Per-controller credentials
  --bind-address=127.0.0.1 \                       # Bind to localhost only
  --terminated-pod-gc-threshold=12500 \            # Limit terminated pod accumulation
  --feature-gates=RotateKubeletServerCertificate=true  # Enable cert rotation
```

**Key hardening steps:**

1. **Disable profiling** (`--profiling=false`) to prevent information exposure through the `/debug/pprof` endpoint.
2. **Bind to localhost** (`--bind-address=127.0.0.1`) if the controller manager's metrics/health endpoints do not need to be externally accessible.
3. **Enable per-controller credentials** (`--use-service-account-credentials=true`).
4. **Rotate certificates** -- enable automatic kubelet server certificate rotation.

### Controller Manager Kubeconfig Security

```yaml
# /etc/kubernetes/controller-manager.conf
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: <base64-ca-cert>
    server: https://api-server:6443
  name: kubernetes
contexts:
- context:
    cluster: kubernetes
    user: system:kube-controller-manager
  name: system:kube-controller-manager@kubernetes
current-context: system:kube-controller-manager@kubernetes
users:
- name: system:kube-controller-manager
  user:
    client-certificate-data: <base64-client-cert>
    client-key-data: <base64-client-key>
```

- The kubeconfig file contains sensitive credentials -- protect with file permissions (`chmod 600`).
- The user identity `system:kube-controller-manager` is bound to the `system:kube-controller-manager` ClusterRole.
- Ensure the kubeconfig is **read-only** and accessible only by the controller manager process.

## Practice Example

**Scenario:** Audit and harden the controller manager configuration on a kubeadm cluster.

```bash
# Step 1: Inspect the current controller manager configuration
cat /etc/kubernetes/manifests/kube-controller-manager.yaml
```

```yaml
# Step 2: Verify the pod spec includes security flags
apiVersion: v1
kind: Pod
metadata:
  name: kube-controller-manager
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-controller-manager
    - --allocate-node-cidrs=true
    - --authentication-kubeconfig=/etc/kubernetes/controller-manager.conf
    - --authorization-kubeconfig=/etc/kubernetes/controller-manager.conf
    - --bind-address=127.0.0.1
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    - --cluster-signing-cert-file=/etc/kubernetes/pki/ca.crt
    - --cluster-signing-key-file=/etc/kubernetes/pki/ca.key
    - --kubeconfig=/etc/kubernetes/controller-manager.conf
    - --profiling=false
    - --root-ca-file=/etc/kubernetes/pki/ca.crt
    - --service-account-private-key-file=/etc/kubernetes/pki/sa.key
    - --use-service-account-credentials=true
    - --tls-cert-file=/etc/kubernetes/pki/controller-manager.crt
    - --tls-private-key-file=/etc/kubernetes/pki/controller-manager.key
    image: registry.k8s.io/kube-controller-manager:v1.30.0
```

```bash
# Step 3: Verify per-controller service accounts exist
kubectl get serviceaccounts -n kube-system | grep controller

# Expected output includes:
# deployment-controller
# replicaset-controller
# service-account-controller
# namespace-controller
# etc.

# Step 4: Verify file permissions on the kubeconfig
ls -la /etc/kubernetes/controller-manager.conf
# Expected: -rw------- 1 root root

# Step 5: Verify the private key file permissions
ls -la /etc/kubernetes/pki/sa.key
# Expected: -rw------- 1 root root
```

## Key Points to Remember

- The controller manager runs **multiple controllers** that manage cluster state -- each has different security implications.
- Always set `--use-service-account-credentials=true` so each controller uses its **own service account** with least-privilege permissions.
- The **service account private key** (`sa.key`) is used to sign tokens -- protect it like any private key.
- **Disable profiling** (`--profiling=false`) to prevent information leakage.
- **Bind to localhost** (`--bind-address=127.0.0.1`) to reduce the network attack surface.
- The ServiceAccount controller creates a **default service account** in every namespace -- consider disabling `automountServiceAccountToken` on default service accounts.
- Protect the controller manager **kubeconfig** file with restrictive file permissions (`600`).

## Study Resources

- [kube-controller-manager Reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-controller-manager/)
- [Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/)
- [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
- [Certificate Signing Requests](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/)
- [Kubernetes Controllers](https://kubernetes.io/docs/concepts/architecture/controller/)

## Hands-On Practice

- [Lab: API Server Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
