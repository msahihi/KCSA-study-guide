# Lab 03: Kubelet Security

## Objectives

By the end of this lab, you will be able to:

- Locate and examine kubelet configuration on a kind cluster node
- Understand key kubelet security settings and their implications
- Test kubelet API access and anonymous authentication behavior
- Review kubelet security parameters including authorization modes and certificate rotation
- Apply hardening practices to a kubelet configuration

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- `curl` installed
- Basic understanding of Kubernetes node architecture

## Estimated Time

30 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster with Multiple Nodes

```bash
# Create a kind cluster with one control plane and one worker
cat <<'EOF' > /tmp/kind-kubelet-lab.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: kubelet-lab
nodes:
- role: control-plane
- role: worker
EOF

kind create cluster --config /tmp/kind-kubelet-lab.yaml --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "kubelet-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-kubelet-lab"
```

### Exercise 1.2: Verify Nodes

```bash
kubectl get nodes -o wide
```

**Expected Output:**

```
NAME                        STATUS   ROLES           AGE   VERSION   INTERNAL-IP   ...
kubelet-lab-control-plane   Ready    control-plane   60s   v1.30.0   172.18.0.3    ...
kubelet-lab-worker          Ready    <none>          40s   v1.30.0   172.18.0.2    ...
```

---

## Part 2: Examining Kubelet Configuration

### Exercise 2.1: Find the Kubelet Configuration File

```bash
# Check how the kubelet is started on the worker node
docker exec kubelet-lab-worker ps aux | grep kubelet | grep -v grep
```

**Expected Output:**

```
root       ... /usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf --config=/var/lib/kubelet/config.yaml ...
```

### Exercise 2.2: Examine the Kubelet Configuration

```bash
# View the kubelet configuration on the worker node
docker exec kubelet-lab-worker cat /var/lib/kubelet/config.yaml
```

**Expected Output:**

```yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    cacheTTL: 0s
    enabled: true
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook
  webhook:
    cacheAuthorizedTTL: 0s
    cacheUnauthorizedTTL: 0s
cgroupDriver: systemd
clusterDNS:
- 10.96.0.10
clusterDomain: cluster.local
...
rotateCertificates: true
runtimeRequestTimeout: 0s
...
```

### Exercise 2.3: Extract Key Security Settings

```bash
echo "=== Kubelet Security Settings Analysis ==="
echo ""

# Check anonymous authentication
ANON_AUTH=$(docker exec kubelet-lab-worker grep -A1 'anonymous:' /var/lib/kubelet/config.yaml | grep 'enabled' | awk '{print $2}')
echo "1. Anonymous Authentication: $ANON_AUTH"
if [ "$ANON_AUTH" = "false" ]; then
  echo "   [GOOD] Anonymous requests to the kubelet API are denied"
else
  echo "   [BAD] Anonymous requests to the kubelet API are allowed!"
fi
echo ""

# Check authorization mode
AUTH_MODE=$(docker exec kubelet-lab-worker grep -A1 'authorization:' /var/lib/kubelet/config.yaml | grep 'mode' | awk '{print $2}')
echo "2. Authorization Mode: $AUTH_MODE"
if [ "$AUTH_MODE" = "Webhook" ]; then
  echo "   [GOOD] Kubelet delegates authorization to the API server"
else
  echo "   [BAD] Authorization is not delegated to the API server"
fi
echo ""

# Check webhook authentication
WEBHOOK_AUTH=$(docker exec kubelet-lab-worker grep -A3 'webhook:' /var/lib/kubelet/config.yaml | head -3 | grep 'enabled' | awk '{print $2}')
echo "3. Webhook Authentication: $WEBHOOK_AUTH"
if [ "$WEBHOOK_AUTH" = "true" ]; then
  echo "   [GOOD] Kubelet authenticates requests via the API server's TokenReview"
else
  echo "   [BAD] Webhook authentication is disabled"
fi
echo ""

# Check certificate rotation
CERT_ROTATE=$(docker exec kubelet-lab-worker grep 'rotateCertificates' /var/lib/kubelet/config.yaml | awk '{print $2}')
echo "4. Certificate Rotation: $CERT_ROTATE"
if [ "$CERT_ROTATE" = "true" ]; then
  echo "   [GOOD] Kubelet will automatically rotate its client certificates"
else
  echo "   [BAD] Certificate rotation is disabled"
fi
echo ""

# Check client CA file
CLIENT_CA=$(docker exec kubelet-lab-worker grep 'clientCAFile' /var/lib/kubelet/config.yaml | awk '{print $2}')
echo "5. Client CA File: $CLIENT_CA"
if [ -n "$CLIENT_CA" ]; then
  echo "   [GOOD] X.509 client certificate authentication is configured"
else
  echo "   [BAD] No client CA configured for certificate authentication"
fi
```

**Expected Output:**

```
=== Kubelet Security Settings Analysis ===

1. Anonymous Authentication: false
   [GOOD] Anonymous requests to the kubelet API are denied

2. Authorization Mode: Webhook
   [GOOD] Kubelet delegates authorization to the API server

3. Webhook Authentication: true
   [GOOD] Kubelet authenticates requests via the API server's TokenReview

4. Certificate Rotation: true
   [GOOD] Kubelet will automatically rotate its client certificates

5. Client CA File: /etc/kubernetes/pki/ca.crt
   [GOOD] X.509 client certificate authentication is configured
```

> **Question:** What is the difference between `AlwaysAllow` and `Webhook` authorization modes for the kubelet?
>
> *Hint: `AlwaysAllow` grants any authenticated request full access to the kubelet API. `Webhook` delegates the decision to the API server's RBAC.*

---

## Part 3: Testing Kubelet API Access

### Exercise 3.1: Find the Kubelet API Port

```bash
# The kubelet API typically runs on port 10250 (HTTPS) and optionally 10255 (HTTP read-only, usually disabled)
echo "=== Checking kubelet ports on worker node ==="

# Check which ports the kubelet is listening on
docker exec kubelet-lab-worker ss -tlnp | grep kubelet
```

**Expected Output:**

```
LISTEN  0  4096  *:10250  *:*  users:(("kubelet",pid=XXX,fd=XX))
```

> **Note:** Only port 10250 (HTTPS) should be open. Port 10255 (HTTP read-only) should NOT be present -- it is disabled by default in modern Kubernetes.

### Exercise 3.2: Test Anonymous Access to the Kubelet API

```bash
# Get the worker node's IP
WORKER_IP=$(docker inspect kubelet-lab-worker --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
echo "Worker IP: $WORKER_IP"

# Try to access the kubelet API anonymously (should be denied)
echo ""
echo "=== Testing anonymous access to kubelet /pods endpoint ==="
docker exec kubelet-lab-control-plane curl -sk https://${WORKER_IP}:10250/pods 2>&1 | head -5
```

**Expected Output:**

```
Worker IP: 172.18.0.2

=== Testing anonymous access to kubelet /pods endpoint ===
Unauthorized
```

### Exercise 3.3: Test Kubelet Access with Valid Credentials

```bash
WORKER_IP=$(docker inspect kubelet-lab-worker --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')

# Access the kubelet API using the API server's client certificate
# (the control plane has the kubelet client cert)
echo "=== Testing authenticated access to kubelet /pods ==="
docker exec kubelet-lab-control-plane curl -sk \
  --cert /etc/kubernetes/pki/apiserver-kubelet-client.crt \
  --key /etc/kubernetes/pki/apiserver-kubelet-client.key \
  https://${WORKER_IP}:10250/pods 2>&1 | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    items = data.get('items', [])
    print(f'SUCCESS: Authenticated access granted. Found {len(items)} pods on worker node.')
    for pod in items[:5]:
        ns = pod.get('metadata', {}).get('namespace', '')
        name = pod.get('metadata', {}).get('name', '')
        print(f'  - {ns}/{name}')
except:
    print('Failed to parse response')
"
```

**Expected Output:**

```
=== Testing authenticated access to kubelet /pods ===
SUCCESS: Authenticated access granted. Found 3 pods on worker node.
  - kube-system/kindnet-xxxxx
  - kube-system/kube-proxy-xxxxx
  - local-path-storage/local-path-provisioner-xxxxx
```

### Exercise 3.4: Explore Kubelet API Endpoints

```bash
WORKER_IP=$(docker inspect kubelet-lab-worker --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')

echo "=== Available Kubelet API Endpoints ==="
echo ""
echo "Endpoint                 | Description"
echo "------------------------ | -----------"
echo "/pods                    | List all pods on this node"
echo "/spec/                   | Node hardware/OS specification"
echo "/stats/summary           | Resource usage statistics"
echo "/metrics                 | Prometheus metrics"
echo "/healthz                 | Kubelet health check"
echo "/run/{ns}/{pod}/{container} | Execute command in container"
echo "/logs/                   | Node log files"
echo ""

# Test the /healthz endpoint (often accessible without full auth)
echo "--- /healthz ---"
docker exec kubelet-lab-control-plane curl -sk https://${WORKER_IP}:10250/healthz
echo ""

# Test the /spec/ endpoint with authentication
echo ""
echo "--- /spec/ (node info) ---"
docker exec kubelet-lab-control-plane curl -sk \
  --cert /etc/kubernetes/pki/apiserver-kubelet-client.crt \
  --key /etc/kubernetes/pki/apiserver-kubelet-client.key \
  https://${WORKER_IP}:10250/spec/ 2>&1 | python3 -c "
import json, sys
data = json.load(sys.stdin)
print(f'  Machine ID: {data.get(\"machine_id\", \"unknown\")}')
print(f'  CPUs: {data.get(\"num_cores\", \"unknown\")}')
print(f'  Memory: {data.get(\"memory_capacity\", 0) // (1024*1024)} MB')
print(f'  OS: {data.get(\"machine_id\", \"unknown\")}')
"
```

### Exercise 3.5: Understand Why Kubelet API Access Is Dangerous

```bash
WORKER_IP=$(docker inspect kubelet-lab-worker --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')

echo "=== Demonstrating kubelet /run endpoint (command execution) ==="
echo ""
echo "The /run endpoint allows executing arbitrary commands in any container on the node."
echo "This is what 'kubectl exec' uses behind the scenes."
echo ""

# First, deploy a test pod to the worker
kubectl run kubelet-test --image=nginx:1.27-alpine --restart=Never --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"kubelet-lab-worker"}}}'
kubectl wait --for=condition=Ready pod/kubelet-test --timeout=30s

# Execute a command via the kubelet API
echo "Executing 'id' in the kubelet-test pod via kubelet API:"
docker exec kubelet-lab-control-plane curl -sk \
  --cert /etc/kubernetes/pki/apiserver-kubelet-client.crt \
  --key /etc/kubernetes/pki/apiserver-kubelet-client.key \
  -X POST \
  "https://${WORKER_IP}:10250/run/default/kubelet-test/kubelet-test" \
  -d "cmd=id" 2>&1
echo ""
```

**Expected Output:**

```
=== Demonstrating kubelet /run endpoint (command execution) ===

The /run endpoint allows executing arbitrary commands in any container on the node.
This is what 'kubectl exec' uses behind the scenes.

Executing 'id' in the kubelet-test pod via kubelet API:
uid=0(root) gid=0(root) groups=0(root)
```

> **Security implication:** Anyone who can reach the kubelet API on port 10250 and has valid credentials can execute commands in ANY container on that node. This is why kubelet authentication and authorization must be properly configured.

---

## Part 4: Reviewing Additional Kubelet Security Settings

### Exercise 4.1: Check for Read-Only Port

```bash
# Verify the read-only port (10255) is disabled
echo "=== Checking read-only port ==="
READONLY_PORT=$(docker exec kubelet-lab-worker grep 'readOnlyPort' /var/lib/kubelet/config.yaml 2>/dev/null | awk '{print $2}')
echo "readOnlyPort setting: ${READONLY_PORT:-not explicitly set (default: 0)}"

if [ "$READONLY_PORT" = "0" ] || [ -z "$READONLY_PORT" ]; then
  echo "[GOOD] Read-only port is disabled"
else
  echo "[BAD] Read-only port is enabled on port $READONLY_PORT"
fi

# Double-check by scanning for the port
docker exec kubelet-lab-worker ss -tlnp | grep 10255 && echo "[BAD] Port 10255 is listening!" || echo "[GOOD] Port 10255 is not listening"
```

**Expected Output:**

```
=== Checking read-only port ===
readOnlyPort setting: 0
[GOOD] Read-only port is disabled
[GOOD] Port 10255 is not listening
```

### Exercise 4.2: Check Kubelet TLS Certificates

```bash
# Examine the kubelet's TLS certificate
echo "=== Kubelet TLS Certificate ==="
docker exec kubelet-lab-worker openssl x509 -in /var/lib/kubelet/pki/kubelet.crt -text -noout 2>/dev/null | grep -A2 'Subject:\|Issuer:\|Not After\|Subject Alternative'
```

**Expected Output (abbreviated):**

```
        Issuer: CN = kubernetes
        Not After : ...
        Subject: O = system:nodes, CN = system:node:kubelet-lab-worker
            X509v3 Subject Alternative Name:
                DNS:kubelet-lab-worker, IP Address:172.18.0.2
```

> **Note:** The kubelet certificate uses the `system:node:` prefix, which is required by the Node authorization mode. The Node authorizer uses this identity to restrict what the kubelet can access.

### Exercise 4.3: Review Kubelet's kubeconfig

```bash
# View the kubelet's kubeconfig (how it connects to the API server)
echo "=== Kubelet kubeconfig ==="
docker exec kubelet-lab-worker cat /etc/kubernetes/kubelet.conf
```

**Expected Output (abbreviated):**

```yaml
apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: ...
    server: https://kubelet-lab-control-plane:6443
  name: default-cluster
contexts:
- context:
    cluster: default-cluster
    namespace: default
    user: default-auth
  name: default-context
current-context: default-context
kind: Config
users:
- name: default-auth
  user:
    client-certificate: /var/lib/kubelet/pki/kubelet-client-current.pem
    client-key: /var/lib/kubelet/pki/kubelet-client-current.pem
```

### Exercise 4.4: Check Protect Kernel Defaults

```bash
# Check if protectKernelDefaults is set
PROTECT_KERNEL=$(docker exec kubelet-lab-worker grep 'protectKernelDefaults' /var/lib/kubelet/config.yaml 2>/dev/null | awk '{print $2}')
echo "protectKernelDefaults: ${PROTECT_KERNEL:-not set (default: false)}"

if [ "$PROTECT_KERNEL" = "true" ]; then
  echo "[GOOD] Kubelet will error if kernel parameters are not as expected"
else
  echo "[INFO] Kubelet does not verify kernel parameters (could be hardened)"
fi
```

---

## Part 5: Kubelet Security Audit Script

### Exercise 5.1: Run a Comprehensive Kubelet Security Check

```bash
cat <<'SCRIPT' > /tmp/kubelet-audit.sh
#!/bin/bash
# Kubelet Security Audit Script

NODE="${1:-kubelet-lab-worker}"
echo "============================================"
echo "  Kubelet Security Audit"
echo "  Node: $NODE"
echo "============================================"
echo ""

PASS=0
WARN=0
FAIL=0

check() {
  local description="$1"
  local status="$2"
  case "$status" in
    PASS) echo "[PASS] $description"; PASS=$((PASS + 1)) ;;
    WARN) echo "[WARN] $description"; WARN=$((WARN + 1)) ;;
    FAIL) echo "[FAIL] $description"; FAIL=$((FAIL + 1)) ;;
  esac
}

CONFIG=$(docker exec "$NODE" cat /var/lib/kubelet/config.yaml 2>/dev/null)

# 1. Anonymous authentication
ANON=$(echo "$CONFIG" | grep -A1 'anonymous:' | grep 'enabled' | awk '{print $2}')
if [ "$ANON" = "false" ]; then
  check "Anonymous authentication is disabled" "PASS"
else
  check "Anonymous authentication should be disabled" "FAIL"
fi

# 2. Authorization mode
AUTH=$(echo "$CONFIG" | grep -A1 'authorization:' | grep 'mode' | awk '{print $2}')
if [ "$AUTH" = "Webhook" ]; then
  check "Authorization mode is Webhook" "PASS"
else
  check "Authorization mode should be Webhook (found: $AUTH)" "FAIL"
fi

# 3. Webhook authentication
WEBHOOK=$(echo "$CONFIG" | grep -B1 -A2 'webhook:' | grep 'enabled' | head -1 | awk '{print $2}')
if [ "$WEBHOOK" = "true" ]; then
  check "Webhook authentication is enabled" "PASS"
else
  check "Webhook authentication should be enabled" "FAIL"
fi

# 4. Certificate rotation
ROTATE=$(echo "$CONFIG" | grep 'rotateCertificates' | awk '{print $2}')
if [ "$ROTATE" = "true" ]; then
  check "Certificate rotation is enabled" "PASS"
else
  check "Certificate rotation should be enabled" "WARN"
fi

# 5. Read-only port
RO_PORT=$(echo "$CONFIG" | grep 'readOnlyPort' | awk '{print $2}')
if [ "$RO_PORT" = "0" ] || [ -z "$RO_PORT" ]; then
  check "Read-only port is disabled" "PASS"
else
  check "Read-only port should be disabled (found: $RO_PORT)" "FAIL"
fi

# 6. Client CA file
CLIENT_CA=$(echo "$CONFIG" | grep 'clientCAFile' | awk '{print $2}')
if [ -n "$CLIENT_CA" ]; then
  check "Client CA file is configured" "PASS"
else
  check "Client CA file should be configured" "FAIL"
fi

# 7. Protect kernel defaults
PROTECT=$(echo "$CONFIG" | grep 'protectKernelDefaults' | awk '{print $2}')
if [ "$PROTECT" = "true" ]; then
  check "Protect kernel defaults is enabled" "PASS"
else
  check "Protect kernel defaults could be enabled" "WARN"
fi

# 8. Event record QPS (logging)
EVENT_QPS=$(echo "$CONFIG" | grep 'eventRecordQPS' | awk '{print $2}')
if [ -n "$EVENT_QPS" ] && [ "$EVENT_QPS" != "0" ]; then
  check "Event recording is rate-limited (QPS: $EVENT_QPS)" "PASS"
else
  check "Event recording rate limiting should be configured" "WARN"
fi

# 9. Port 10255 not listening
LISTENING=$(docker exec "$NODE" ss -tlnp 2>/dev/null | grep 10255)
if [ -z "$LISTENING" ]; then
  check "Port 10255 (read-only) is not listening" "PASS"
else
  check "Port 10255 (read-only) should not be listening" "FAIL"
fi

# 10. Port 10250 is listening (required)
LISTENING_SECURE=$(docker exec "$NODE" ss -tlnp 2>/dev/null | grep 10250)
if [ -n "$LISTENING_SECURE" ]; then
  check "Port 10250 (secure) is listening" "PASS"
else
  check "Port 10250 (secure) should be listening" "FAIL"
fi

echo ""
echo "============================================"
echo "  Results: $PASS passed, $WARN warnings, $FAIL failed"
echo "============================================"
SCRIPT

chmod +x /tmp/kubelet-audit.sh

# Run against the worker node
bash /tmp/kubelet-audit.sh kubelet-lab-worker

echo ""
echo "--- Running against control plane node ---"
echo ""
bash /tmp/kubelet-audit.sh kubelet-lab-control-plane
```

**Expected Output:**

```
============================================
  Kubelet Security Audit
  Node: kubelet-lab-worker
============================================

[PASS] Anonymous authentication is disabled
[PASS] Authorization mode is Webhook
[PASS] Webhook authentication is enabled
[PASS] Certificate rotation is enabled
[PASS] Read-only port is disabled
[PASS] Client CA file is configured
[WARN] Protect kernel defaults could be enabled
[WARN] Event recording rate limiting should be configured
[PASS] Port 10255 (read-only) is not listening
[PASS] Port 10250 (secure) is listening

============================================
  Results: 8 passed, 2 warnings, 0 failed
============================================
```

---

## Challenge Exercise

### Harden the Kubelet Configuration

Apply additional hardening to the worker node's kubelet configuration.

```bash
# First, view the current config
docker exec kubelet-lab-worker cat /var/lib/kubelet/config.yaml > /tmp/kubelet-config-original.yaml
echo "Original config saved."

# Create a hardened configuration patch
# Note: In kind, we modify the config directly on the node
docker exec kubelet-lab-worker sh -c 'cat >> /var/lib/kubelet/config.yaml << INNEREOF
protectKernelDefaults: true
eventRecordQPS: 50
streamingConnectionIdleTimeout: 5m0s
makeIPTablesUtilChains: true
INNEREOF
'

echo "Hardened settings appended to kubelet config."
echo ""
echo "=== Hardening Changes ==="
echo "1. protectKernelDefaults: true"
echo "   - Kubelet errors if required kernel parameters are not correctly set"
echo "   - Prevents the node from running if security-sensitive kernel settings are wrong"
echo ""
echo "2. eventRecordQPS: 50"
echo "   - Limits the rate of event creation to prevent event flooding"
echo "   - Helps prevent DoS through excessive event generation"
echo ""
echo "3. streamingConnectionIdleTimeout: 5m0s"
echo "   - Closes idle exec/attach/port-forward connections after 5 minutes"
echo "   - Reduces the window for session hijacking"
echo ""
echo "4. makeIPTablesUtilChains: true"
echo "   - Ensures kubelet creates required iptables utility chains"
echo "   - Required for proper network policy enforcement"
echo ""

# Restart kubelet to apply changes
docker exec kubelet-lab-worker systemctl restart kubelet

# Wait for node to become ready
echo "Waiting for node to become ready after restart..."
sleep 10
kubectl wait --for=condition=Ready node/kubelet-lab-worker --timeout=60s

# Re-run the audit
echo ""
echo "=== Re-running security audit ==="
bash /tmp/kubelet-audit.sh kubelet-lab-worker
```

**Expected Output:**

```
Hardened settings appended to kubelet config.

=== Hardening Changes ===
1. protectKernelDefaults: true
   ...
2. eventRecordQPS: 50
   ...
3. streamingConnectionIdleTimeout: 5m0s
   ...
4. makeIPTablesUtilChains: true
   ...

Waiting for node to become ready after restart...
node/kubelet-lab-worker condition met

=== Re-running security audit ===
============================================
  Kubelet Security Audit
  Node: kubelet-lab-worker
============================================

[PASS] Anonymous authentication is disabled
[PASS] Authorization mode is Webhook
[PASS] Webhook authentication is enabled
[PASS] Certificate rotation is enabled
[PASS] Read-only port is disabled
[PASS] Client CA file is configured
[PASS] Protect kernel defaults is enabled
[PASS] Event recording is rate-limited (QPS: 50)
[PASS] Port 10255 (read-only) is not listening
[PASS] Port 10250 (secure) is listening

============================================
  Results: 10 passed, 0 warnings, 0 failed
============================================
```

---

## Cleanup

```bash
# Delete test resources
kubectl delete pod kubelet-test --ignore-not-found

# Delete the kind cluster
kind delete cluster --name kubelet-lab

# Remove temporary files
rm -f /tmp/kind-kubelet-lab.yaml /tmp/kubelet-audit.sh /tmp/kubelet-config-original.yaml
```

---

## Summary

In this lab, you explored kubelet security in depth:

| Topic                    | What You Did                                                      |
|--------------------------|-------------------------------------------------------------------|
| Kubelet Configuration    | Located and examined security-related settings in config.yaml     |
| Anonymous Authentication | Verified anonymous auth is disabled and tested the behavior       |
| Kubelet API              | Tested authenticated and unauthenticated access to port 10250     |
| Authorization Mode       | Confirmed Webhook mode delegates authorization to the API server  |
| Certificate Rotation     | Verified automatic client certificate rotation is enabled         |
| Security Audit           | Built and ran a comprehensive kubelet security audit script       |
| Hardening                | Applied additional security settings and verified improvements    |

Key takeaways:

- The kubelet API (port 10250) provides **direct access to containers** on a node, making it a high-value target
- **Anonymous authentication must be disabled** and **Webhook authorization** should be used
- The **read-only port (10255)** must be disabled in production as it exposes node and pod information without authentication
- **Certificate rotation** ensures kubelet credentials are refreshed automatically
- The kubelet's identity (`system:node:<nodename>`) is used by the **Node authorizer** to restrict its API access
- Regular **security audits** of kubelet configuration are essential for maintaining cluster security

---

## Solutions

<details>
<summary>Question: AlwaysAllow vs. Webhook authorization</summary>

**AlwaysAllow:**

- Any authenticated request is granted full access to the kubelet API
- This means any user with a valid certificate or token can:
  - List all pods on the node
  - Execute commands in any container
  - Read container logs
  - Access node statistics and metrics
- This is a critical security misconfiguration

**Webhook:**

- The kubelet delegates authorization decisions to the API server
- The API server's RBAC rules determine what the requester can do
- This ensures consistent authorization across the cluster
- Only users/service accounts with the appropriate RBAC permissions can access kubelet endpoints
- The API server uses `SubjectAccessReview` to evaluate each request

Example: With Webhook authorization, a service account that can only list pods in namespace `default` cannot execute commands in containers in namespace `kube-system`, even if those containers run on the same node.

**Recommendation:** Always use `Webhook` authorization mode in production. `AlwaysAllow` should never be used.

</details>

<details>
<summary>Challenge: Additional Kubelet Hardening Options</summary>

Beyond what was covered in the exercise, consider these additional kubelet hardening settings:

```yaml
# Limit which registries pods can pull images from
allowedUnsafeSysctls: []

# Enable TLS version requirements
tlsMinVersion: VersionTLS12
tlsCipherSuites:
  - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
  - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384

# Set server TLS bootstrap certificate rotation
serverTLSBootstrap: true
```

In managed Kubernetes environments (EKS, GKE, AKS), many of these settings are pre-configured. However, for self-managed clusters, it is the administrator's responsibility to apply these hardening measures.

CIS Kubernetes Benchmark Section 4 covers kubelet security in detail and provides a comprehensive checklist of settings to verify.

</details>
