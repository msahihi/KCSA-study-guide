# Kubelet Security

## Overview

The **kubelet** is the primary node agent that runs on every node in the cluster. It registers the node with the API server, receives pod specifications (PodSpecs), and ensures containers are running and healthy. The kubelet exposes its own API on port **10250** (HTTPS) and historically on a **read-only port 10255** (HTTP). Because the kubelet has direct access to the container runtime and can execute commands inside containers, a compromised kubelet gives an attacker full control over all workloads on that node.

Kubelet security is a high-priority topic for the KCSA exam. You must understand how to disable anonymous access, enforce authentication and authorization, secure the kubelet API, and apply CIS Benchmark recommendations.

## Key Topics

### Kubelet Role and Architecture

```
                    +-------------------+
                    |   kube-apiserver  |
                    +--------+----------+
                             |
                      TLS (port 6443)
                             |
                    +--------v----------+
                    |      kubelet      |  Port 10250 (HTTPS API)
                    |                   |  Port 10255 (Read-only, HTTP - DISABLE)
                    +--------+----------+
                             |
                    +--------v----------+
                    |  Container Runtime |  (containerd via CRI)
                    +--------+----------+
                             |
                    +--------v----------+
                    |    Containers      |
                    +-------------------+
```

The kubelet:

- **Receives** PodSpecs from the API server.
- **Manages** container lifecycle (start, stop, restart) via the Container Runtime Interface (CRI).
- **Reports** node status and pod status back to the API server.
- **Exposes** an API that allows exec, logs, port-forward, and metrics operations.

### Kubelet Authentication

By default, the kubelet allows **anonymous requests** -- this is a critical security risk.

#### Disabling Anonymous Authentication

```bash
# In kubelet configuration or command-line flag
kubelet --anonymous-auth=false
```

```yaml
# /var/lib/kubelet/config.yaml (kubelet configuration file)
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false        # CRITICAL: Disable anonymous access
  webhook:
    enabled: true         # Enable webhook authentication (delegates to API server)
    cacheTTL: 2m0s
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt  # Allow x509 client certificate auth
```

#### Certificate-Based Authentication

```bash
# The kubelet uses client certificates to authenticate to the API server
kubelet \
  --kubeconfig=/etc/kubernetes/kubelet.conf \
  --client-ca-file=/etc/kubernetes/pki/ca.crt
```

- The kubelet authenticates to the API server using client certificates specified in its kubeconfig.
- Requests **to** the kubelet API can be authenticated using client certificates validated against `--client-ca-file`.
- The kubelet identity follows the format: `system:node:<nodeName>`, in the group `system:nodes`.

### Kubelet Authorization

After authentication, the kubelet must determine if the request is authorized.

#### Webhook Authorization (Recommended)

```yaml
# /var/lib/kubelet/config.yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authorization:
  mode: Webhook          # Delegates authorization decisions to the API server
  webhook:
    cacheAuthorizedTTL: 5m0s
    cacheUnauthorizedTTL: 30s
```

- **Webhook mode** (recommended): The kubelet asks the API server whether the request is allowed, leveraging RBAC.
- **AlwaysAllow mode** (insecure): Every authenticated request is authorized -- **never use this in production**.

```bash
# INSECURE - DO NOT USE
kubelet --authorization-mode=AlwaysAllow

# SECURE - RECOMMENDED
kubelet --authorization-mode=Webhook
```

### Read-Only Port Security

The kubelet historically exposed a **read-only port** (10255) that serves metrics and basic node information over HTTP **without authentication**.

```yaml
# /var/lib/kubelet/config.yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
readOnlyPort: 0          # CRITICAL: Disable the read-only port (set to 0)
```

**Why disable the read-only port?**

- It exposes **pod information**, **node metrics**, and **running container details** without any authentication.
- An attacker with network access to port 10255 can enumerate workloads, find vulnerable pods, and gather reconnaissance.
- In Kubernetes v1.30, the read-only port is disabled by default in new kubeadm clusters, but older clusters may still have it enabled.

```bash
# Verify the read-only port is disabled
curl http://<node-ip>:10255/pods
# Should return "connection refused" if properly disabled
```

### Kubelet TLS Bootstrapping

TLS bootstrapping allows kubelets to automatically obtain certificates when joining a cluster.

```yaml
# Bootstrap kubeconfig for new nodes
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
    user: kubelet-bootstrap
  name: bootstrap
current-context: bootstrap
users:
- name: kubelet-bootstrap
  user:
    token: <bootstrap-token>
```

**TLS Bootstrap Process:**

1. New node starts kubelet with a **bootstrap token**.
2. Kubelet creates a **CertificateSigningRequest (CSR)**.
3. The CSR is **approved** (automatically or manually).
4. Kubelet receives a signed certificate and uses it for subsequent communication.
5. Kubelet can **rotate** certificates automatically before they expire.

```yaml
# Enable certificate rotation in kubelet configuration
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
rotateCertificates: true               # Auto-rotate client certificates
serverTLSBootstrap: true               # Request serving certificate from API server
```

```bash
# Kubelet flags for TLS
kubelet \
  --rotate-certificates=true \
  --rotate-server-certificates=true \
  --tls-cert-file=/var/lib/kubelet/pki/kubelet.crt \
  --tls-private-key-file=/var/lib/kubelet/pki/kubelet.key
```

### Kubelet Configuration Security

```yaml
# Comprehensive secure kubelet configuration
# /var/lib/kubelet/config.yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
    cacheTTL: 2m0s
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
readOnlyPort: 0
protectKernelDefaults: true     # Fail if kernel parameters are not as expected
makeIPTablesUtilChains: true
eventRecordQPS: 5
tlsCertFile: /var/lib/kubelet/pki/kubelet.crt
tlsPrivateKeyFile: /var/lib/kubelet/pki/kubelet.key
tlsMinVersion: VersionTLS12
rotateCertificates: true
serverTLSBootstrap: true
```

#### Protecting Kubelet Files

```bash
# Verify kubelet configuration file permissions
ls -la /var/lib/kubelet/config.yaml
# Expected: -rw------- 1 root root

# Verify kubelet kubeconfig permissions
ls -la /etc/kubernetes/kubelet.conf
# Expected: -rw------- 1 root root

# Verify kubelet certificate permissions
ls -la /var/lib/kubelet/pki/
# Expected: certificates readable only by root
```

### CIS Benchmark Items for Kubelet

The **CIS Kubernetes Benchmark** includes specific checks for kubelet security. These are commonly tested on the KCSA exam.

| CIS ID | Check | Recommendation |
|--------|-------|---------------|
| 4.2.1 | Ensure `--anonymous-auth` is set to `false` | Disable anonymous authentication |
| 4.2.2 | Ensure `--authorization-mode` is not `AlwaysAllow` | Use `Webhook` authorization |
| 4.2.3 | Ensure `--client-ca-file` is set | Enable client certificate authentication |
| 4.2.4 | Ensure `--read-only-port` is set to `0` | Disable the read-only port |
| 4.2.5 | Ensure `--streaming-connection-idle-timeout` is not `0` | Set timeout for streaming connections |
| 4.2.6 | Ensure `--protect-kernel-defaults` is `true` | Protect required kernel parameters |
| 4.2.7 | Ensure `--make-iptables-util-chains` is `true` | Allow kubelet to manage iptables |
| 4.2.8 | Ensure `--hostname-override` is not set (if applicable) | Use actual hostname for node identity |
| 4.2.10 | Ensure `--tls-cert-file` and `--tls-private-key-file` are set | Configure kubelet TLS |
| 4.2.11 | Ensure `--rotate-certificates` is `true` | Enable automatic certificate rotation |
| 4.2.12 | Verify `RotateKubeletServerCertificate` is `true` | Enable server certificate rotation |

```bash
# Run CIS benchmark checks for kubelet using kube-bench
kube-bench run --targets node
```

### Kubelet API Endpoints

The kubelet API (port 10250) exposes powerful endpoints:

| Endpoint | Method | Risk Level | Description |
|----------|--------|------------|-------------|
| `/pods` | GET | Medium | List all pods on the node |
| `/run/{namespace}/{pod}/{container}` | POST | **Critical** | Execute commands in a container |
| `/exec/{namespace}/{pod}/{container}` | GET/POST | **Critical** | Interactive exec into a container |
| `/logs/{logpath}` | GET | Medium | Read container logs |
| `/metrics` | GET | Low | Prometheus metrics |
| `/healthz` | GET | Low | Health check |
| `/configz` | GET | Medium | Kubelet configuration (if enabled) |

- The `/run` and `/exec` endpoints allow **arbitrary command execution** inside containers.
- Without proper authentication and authorization, anyone with network access to port 10250 can execute commands in any container on the node.

## Practice Example

**Scenario:** Audit and harden the kubelet on a worker node to comply with CIS Benchmark recommendations.

```bash
# Step 1: Check current kubelet configuration
cat /var/lib/kubelet/config.yaml

# Step 2: Verify anonymous auth is disabled
curl -sk https://localhost:10250/pods
# Should return 401 Unauthorized (not a list of pods)

# Step 3: Verify read-only port is disabled
curl -s http://localhost:10255/pods
# Should return "connection refused"

# Step 4: Check kubelet process flags
ps aux | grep kubelet | grep -v grep
```

```yaml
# Step 5: Apply hardened kubelet configuration
# /var/lib/kubelet/config.yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
readOnlyPort: 0
protectKernelDefaults: true
streamingConnectionIdleTimeout: 5m
tlsMinVersion: VersionTLS12
rotateCertificates: true
serverTLSBootstrap: true
eventRecordQPS: 5
```

```bash
# Step 6: Restart kubelet to apply changes
sudo systemctl restart kubelet

# Step 7: Verify kubelet is running and healthy
sudo systemctl status kubelet
kubectl get nodes
```

## Key Points to Remember

- **Disable anonymous authentication** (`anonymous.enabled: false`) -- this is the most critical kubelet security setting.
- Set authorization mode to **Webhook** (not `AlwaysAllow`) so the API server decides who can access the kubelet API.
- **Disable the read-only port** (`readOnlyPort: 0`) -- it exposes pod and node information without authentication.
- The kubelet API endpoints `/run` and `/exec` allow **command execution in containers** -- they must be protected.
- Enable **TLS certificate rotation** (`rotateCertificates: true`) to avoid certificate expiry.
- The kubelet authenticates as `system:node:<nodeName>` in the group `system:nodes`.
- **CIS Benchmark section 4.2** covers kubelet security -- know the key checks and recommended values.

## Study Resources

- [Kubelet Authentication/Authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/)
- [kubelet Reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet/)
- [TLS Bootstrapping](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-tls-bootstrapping/)
- [Kubelet Configuration (v1beta1)](https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [Security Checklist - Kubelet](https://kubernetes.io/docs/concepts/security/security-checklist/)

## Hands-On Practice

- [Lab: Kubelet Security](../../labs/02-cluster-component-security/lab-03-kubelet-security.md)
