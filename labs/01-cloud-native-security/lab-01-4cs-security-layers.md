# Lab 01: Exploring the 4Cs of Cloud Native Security

## Objectives

By the end of this lab, you will be able to:

- Explain the 4Cs model (Code, Container, Cluster, Cloud) and how each layer contributes to defense in depth
- Set up a local Kubernetes environment using kind
- Identify and apply security controls at each layer of the 4Cs model
- Classify real-world security controls into their corresponding layer

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- `trivy` CLI installed (v0.50.x or later)
- Basic familiarity with the Linux command line

## Estimated Time

30 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster

Create a kind cluster that we will use throughout this lab.

```bash
# Create a kind cluster named "4cs-lab"
kind create cluster --name 4cs-lab --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "4cs-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
Set kubectl context to "kind-4cs-lab"
You can now use your cluster with:

kubectl cluster-info --context kind-4cs-lab

Have a nice day! 👋
```

### Exercise 1.2: Verify the Cluster

```bash
# Verify the cluster is running
kubectl cluster-info --context kind-4cs-lab

# Check nodes
kubectl get nodes
```

**Expected Output:**

```
Kubernetes control plane is running at https://127.0.0.1:XXXXX
CoreDNS is running at https://127.0.0.1:XXXXX/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy

NAME                    STATUS   ROLES           AGE   VERSION
4cs-lab-control-plane   Ready    control-plane   60s   v1.30.0
```

---

## Part 2: Layer 1 - Code Security

The innermost layer of the 4Cs model focuses on the application code itself.

### Exercise 2.1: Create a Sample Application with a Security Flaw

Create a simple application that has a known security issue (hardcoded credentials).

```bash
# Create a working directory
mkdir -p /tmp/4cs-lab && cd /tmp/4cs-lab

# Create a sample Python application with a hardcoded secret
cat <<'EOF' > app.py
from flask import Flask
import os

app = Flask(__name__)

# BAD PRACTICE: Hardcoded database credentials
DB_PASSWORD = "supersecret123"
API_KEY = "AKIAIOSFODNN7EXAMPLE"

@app.route('/')
def hello():
    return "Hello from the 4Cs Lab!"

@app.route('/health')
def health():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
EOF
```

### Exercise 2.2: Scan the Code for Secrets

Use `grep` to detect hardcoded secrets (in production, you would use tools like `gitleaks`, `trufflehog`, or `detect-secrets`).

```bash
# Simple scan for common secret patterns
grep -n -E '(password|secret|api_key|API_KEY|AKIA)' /tmp/4cs-lab/app.py
```

**Expected Output:**

```
7:DB_PASSWORD = "supersecret123"
8:API_KEY = "AKIAIOSFODNN7EXAMPLE"
```

### Exercise 2.3: Fix the Code Security Issue

```bash
# Create the fixed version that uses environment variables
cat <<'EOF' > /tmp/4cs-lab/app_fixed.py
from flask import Flask
import os

app = Flask(__name__)

# GOOD PRACTICE: Read credentials from environment variables
DB_PASSWORD = os.environ.get('DB_PASSWORD', '')
API_KEY = os.environ.get('API_KEY', '')

@app.route('/')
def hello():
    return "Hello from the 4Cs Lab!"

@app.route('/health')
def health():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
EOF

# Verify the fix - should return no matches for hardcoded values
grep -n -E '(supersecret|AKIAIOSFODNN7)' /tmp/4cs-lab/app_fixed.py
echo "Exit code: $?"
```

**Expected Output:**

```
Exit code: 1
```

> **Question:** Why is it important to scan code for secrets before building container images?
>
> *Hint: Once a secret is baked into an image layer, it persists even if you delete the file in a later layer.*

---

## Part 3: Layer 2 - Container Security

The second layer focuses on securing the container images and runtime.

### Exercise 3.1: Scan a Vulnerable Container Image

```bash
# Scan a known-vulnerable image with Trivy
trivy image --severity HIGH,CRITICAL nginx:1.21.0
```

**Expected Output (abbreviated):**

```
nginx:1.21.0 (debian 10.10)

Total: XX (HIGH: XX, CRITICAL: XX)

┌──────────────────┬────────────────┬──────────┬───────────────────┬───────────────┬──────────────────────────────────────┐
│     Library      │ Vulnerability  │ Severity │ Installed Version │ Fixed Version │                Title                 │
├──────────────────┼────────────────┼──────────┼───────────────────┼───────────────┼──────────────────────────────────────┤
│ curl             │ CVE-2021-22945 │ CRITICAL │ 7.64.0-4+deb10u2  │ 7.64.0-4+...  │ curl: use-after-free and ...          │
│ libc6            │ CVE-2021-33574 │ CRITICAL │ 2.28-10           │               │ glibc: mq_notify does ...            │
│ ...              │ ...            │ ...      │ ...               │ ...           │ ...                                  │
└──────────────────┴────────────────┴──────────┴───────────────────┴───────────────┴──────────────────────────────────────┘
```

### Exercise 3.2: Compare with a Newer Image

```bash
# Scan a newer version of the same image
trivy image --severity HIGH,CRITICAL nginx:1.27-alpine
```

**Expected Output (abbreviated):**

```
nginx:1.27-alpine (alpine 3.20.x)

Total: 0 (HIGH: 0, CRITICAL: 0)
```

> **Question:** Why does the Alpine-based image typically have fewer vulnerabilities?
>
> *Hint: Think about the base image size and the number of installed packages.*

### Exercise 3.3: Run a Container as Non-Root

```bash
# Deploy a pod that runs as root (BAD)
kubectl run root-pod --image=nginx:1.27-alpine --restart=Never

# Check which user the container is running as
kubectl exec root-pod -- id
```

**Expected Output:**

```
uid=0(root) gid=0(root) groups=0(root)
```

```bash
# Deploy a pod that runs as non-root (GOOD)
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: nonroot-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
  containers:
  - name: app
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
EOF

# Check which user the container is running as
kubectl exec nonroot-pod -- id
```

**Expected Output:**

```
uid=1000 gid=1000 groups=1000
```

---

## Part 4: Layer 3 - Cluster Security

The third layer focuses on securing the Kubernetes cluster itself.

### Exercise 4.1: Check Pod Security Standards

```bash
# Create a namespace with Pod Security Standards enforced
kubectl create namespace pss-test

# Label the namespace with the "restricted" Pod Security Standard
kubectl label namespace pss-test \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted
```

**Expected Output:**

```
namespace/pss-test created
namespace/pss-test labeled
```

### Exercise 4.2: Test Pod Security Enforcement

```bash
# Try to create a privileged pod in the restricted namespace (should fail)
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
  namespace: pss-test
spec:
  containers:
  - name: test
    image: nginx:1.27-alpine
    securityContext:
      privileged: true
EOF
```

**Expected Output:**

```
Error from server (Forbidden): error when creating "STDIN": pods "privileged-pod" is
forbidden: violates PodSecurity "restricted:latest": privileged
(container "test" must not set securityContext.privileged=true),
allowPrivilegeEscalation != false (container "test" must set
securityContext.allowPrivilegeEscalation=false), ...
```

### Exercise 4.3: Check RBAC Configuration

```bash
# List ClusterRoles - these define cluster-wide permissions
kubectl get clusterroles | head -20

# Look at the cluster-admin role (the most powerful role)
kubectl describe clusterrole cluster-admin
```

**Expected Output (abbreviated):**

```
Name:         cluster-admin
Labels:       kubernetes.io/bootstrapping=rbac-defaults
Annotations:  rbac.authorization.kubernetes.io/autoupdate: true
PolicyRule:
  Resources  Non-Resource URLs  Resource Names  Verbs
  ---------  -----------------  --------------  -----
  *.*        []                 []              [*]
             [*]                []              [*]
```

> **Question:** Why is it dangerous to grant the `cluster-admin` ClusterRole broadly?
>
> *Hint: Look at the Verbs and Resources columns. What does `*` mean?*

---

## Part 5: Layer 4 - Cloud / Infrastructure Security

The outermost layer focuses on the underlying infrastructure. In our kind cluster, we can examine node-level security.

### Exercise 5.1: Examine Node Security

```bash
# Check the kind node's Docker security settings
docker inspect 4cs-lab-control-plane --format '{{json .HostConfig.SecurityOpt}}' | python3 -m json.tool
```

**Expected Output:**

```json
[
    "label=disable"
]
```

### Exercise 5.2: Check Node Operating System Details

```bash
# Exec into the kind node to examine OS-level security
docker exec 4cs-lab-control-plane cat /etc/os-release
```

**Expected Output:**

```
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
...
```

### Exercise 5.3: Check Kernel Security Parameters

```bash
# Check important kernel security parameters on the node
docker exec 4cs-lab-control-plane sysctl kernel.unprivileged_userns_clone 2>/dev/null || echo "Parameter not available"
docker exec 4cs-lab-control-plane sysctl net.ipv4.ip_forward
docker exec 4cs-lab-control-plane sysctl kernel.panic
```

**Expected Output (example):**

```
Parameter not available
net.ipv4.ip_forward = 1
kernel.panic = 10
```

---

## Part 6: Classifying Security Controls

### Exercise 6.1: Classification Practice

For each security control listed below, identify which layer of the 4Cs model it belongs to. Write your answers before checking the solutions.

| # | Security Control                          | Your Answer | Layer       |
|---|-------------------------------------------|-------------|-------------|
| 1 | Static code analysis (SAST)               |             |             |
| 2 | Image vulnerability scanning              |             |             |
| 3 | Network Policies                          |             |             |
| 4 | Firewall rules on VPC                     |             |             |
| 5 | Running containers as non-root            |             |             |
| 6 | Dependency scanning (SCA)                 |             |             |
| 7 | RBAC policies                             |             |             |
| 8 | Encrypting data at rest (etcd)            |             |             |
| 9 | Using distroless base images              |             |             |
| 10| IAM roles for service accounts            |             |             |

---

## Challenge Exercise

### Build a Security Checklist Validator

Create a script that checks multiple 4Cs controls on the current cluster.

```bash
cat <<'SCRIPT' > /tmp/4cs-lab/security-check.sh
#!/bin/bash
echo "========================================"
echo "  4Cs Security Layer Quick Audit"
echo "========================================"
echo ""

PASS=0
FAIL=0

check() {
  local description="$1"
  local result="$2"
  if [ "$result" = "PASS" ]; then
    echo "[PASS] $description"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $description"
    FAIL=$((FAIL + 1))
  fi
}

echo "--- Layer: Cluster ---"

# Check 1: Pod Security Standards on default namespace
PSS=$(kubectl get namespace default -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' 2>/dev/null)
if [ -n "$PSS" ] && [ "$PSS" != "privileged" ]; then
  check "Default namespace has Pod Security Standard (non-privileged)" "PASS"
else
  check "Default namespace has Pod Security Standard (non-privileged)" "FAIL"
fi

# Check 2: No pods running as root in default namespace
ROOT_PODS=$(kubectl get pods --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | head -5)
if [ -z "$ROOT_PODS" ]; then
  check "No running pods in default namespace" "PASS"
else
  check "No running pods in default namespace (found pods to audit)" "FAIL"
fi

# Check 3: RBAC is enabled
RBAC=$(kubectl api-versions | grep rbac.authorization.k8s.io)
if [ -n "$RBAC" ]; then
  check "RBAC API is available" "PASS"
else
  check "RBAC API is available" "FAIL"
fi

# Check 4: Check if anonymous auth is tested
ANON=$(kubectl auth can-i list pods --as=system:anonymous 2>/dev/null)
if [ "$ANON" = "no" ]; then
  check "Anonymous user cannot list pods" "PASS"
else
  check "Anonymous user cannot list pods" "FAIL"
fi

echo ""
echo "--- Layer: Container ---"

# Check 5: Check if trivy is available
if command -v trivy &> /dev/null; then
  check "Trivy image scanner is installed" "PASS"
else
  check "Trivy image scanner is installed" "FAIL"
fi

echo ""
echo "========================================"
echo "  Results: $PASS passed, $FAIL failed"
echo "========================================"
SCRIPT

chmod +x /tmp/4cs-lab/security-check.sh
bash /tmp/4cs-lab/security-check.sh
```

**Expected Output (varies based on your setup):**

```
========================================
  4Cs Security Layer Quick Audit
========================================

--- Layer: Cluster ---
[FAIL] Default namespace has Pod Security Standard (non-privileged)
[FAIL] No running pods in default namespace (found pods to audit)
[PASS] RBAC API is available
[PASS] Anonymous user cannot list pods

--- Layer: Container ---
[PASS] Trivy image scanner is installed

========================================
  Results: 3 passed, 2 failed
========================================
```

**Your task:** Extend the script to add at least two more checks, one for the Code layer and one for the Cloud layer.

---

## Cleanup

```bash
# Delete the test pods
kubectl delete pod root-pod nonroot-pod --ignore-not-found

# Delete the test namespace
kubectl delete namespace pss-test

# Delete the kind cluster
kind delete cluster --name 4cs-lab

# Remove temporary files
rm -rf /tmp/4cs-lab
```

---

## Summary

In this lab, you explored all four layers of the Cloud Native Security model:

| Layer     | What You Did                                              |
|-----------|-----------------------------------------------------------|
| Code      | Scanned application source code for hardcoded secrets     |
| Container | Scanned images with Trivy, ran containers as non-root     |
| Cluster   | Applied Pod Security Standards, reviewed RBAC             |
| Cloud     | Examined node OS, kernel parameters, Docker security opts |

Key takeaways:

- Defense in depth means applying security at **every** layer, not just one
- A vulnerability at any single layer can compromise the entire application
- The 4Cs model provides a structured framework for thinking about cloud native security

---

## Solutions

<details>
<summary>Exercise 6.1: Classification Answers</summary>

| # | Security Control                          | Layer     |
|---|-------------------------------------------|-----------|
| 1 | Static code analysis (SAST)               | Code      |
| 2 | Image vulnerability scanning              | Container |
| 3 | Network Policies                          | Cluster   |
| 4 | Firewall rules on VPC                     | Cloud     |
| 5 | Running containers as non-root            | Container |
| 6 | Dependency scanning (SCA)                 | Code      |
| 7 | RBAC policies                             | Cluster   |
| 8 | Encrypting data at rest (etcd)            | Cluster   |
| 9 | Using distroless base images              | Container |
| 10| IAM roles for service accounts            | Cloud     |

</details>

<details>
<summary>Challenge Exercise: Extended Security Check Script</summary>

```bash
#!/bin/bash
echo "========================================"
echo "  4Cs Security Layer Quick Audit"
echo "========================================"
echo ""

PASS=0
FAIL=0

check() {
  local description="$1"
  local result="$2"
  if [ "$result" = "PASS" ]; then
    echo "[PASS] $description"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $description"
    FAIL=$((FAIL + 1))
  fi
}

echo "--- Layer: Code ---"

# Check: No hardcoded secrets in sample app
if [ -f /tmp/4cs-lab/app_fixed.py ]; then
  SECRETS=$(grep -cE '(supersecret|AKIAIOSFODNN7)' /tmp/4cs-lab/app_fixed.py 2>/dev/null)
  if [ "$SECRETS" = "0" ]; then
    check "No hardcoded secrets in application code" "PASS"
  else
    check "No hardcoded secrets in application code" "FAIL"
  fi
else
  check "Fixed application code exists" "FAIL"
fi

echo ""
echo "--- Layer: Container ---"

if command -v trivy &> /dev/null; then
  check "Trivy image scanner is installed" "PASS"
else
  check "Trivy image scanner is installed" "FAIL"
fi

echo ""
echo "--- Layer: Cluster ---"

RBAC=$(kubectl api-versions 2>/dev/null | grep rbac.authorization.k8s.io)
if [ -n "$RBAC" ]; then
  check "RBAC API is available" "PASS"
else
  check "RBAC API is available" "FAIL"
fi

ANON=$(kubectl auth can-i list pods --as=system:anonymous 2>/dev/null)
if [ "$ANON" = "no" ]; then
  check "Anonymous user cannot list pods" "PASS"
else
  check "Anonymous user cannot list pods" "FAIL"
fi

echo ""
echo "--- Layer: Cloud ---"

# Check: Node kernel has IP forwarding for Kubernetes networking
NODE=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
if [ -n "$NODE" ]; then
  IP_FWD=$(docker exec "$NODE" sysctl -n net.ipv4.ip_forward 2>/dev/null)
  if [ "$IP_FWD" = "1" ]; then
    check "Node has IP forwarding enabled (required for k8s networking)" "PASS"
  else
    check "Node has IP forwarding enabled (required for k8s networking)" "FAIL"
  fi
else
  check "Node is accessible for infrastructure checks" "FAIL"
fi

echo ""
echo "========================================"
echo "  Results: $PASS passed, $FAIL failed"
echo "========================================"
```

</details>

<details>
<summary>Question: Why is it important to scan code for secrets?</summary>

Secrets embedded in code get baked into container image layers. Even if you delete the file in a subsequent Dockerfile layer, the secret remains in the earlier layer and can be extracted. Additionally, if the code is in a version control system, the secret persists in the commit history. This is why it is critical to scan code **before** building images and to use external secret management solutions (like Kubernetes Secrets, HashiCorp Vault, or cloud provider secret stores).

</details>

<details>
<summary>Question: Why does Alpine have fewer vulnerabilities?</summary>

Alpine Linux is a minimal distribution that uses `musl libc` and `busybox` instead of the larger `glibc` and GNU coreutils. This means:

- Fewer packages installed by default, so fewer potential vulnerabilities
- Smaller image size (typically 5-10 MB vs. 100+ MB for Debian-based images)
- Smaller attack surface overall

However, Alpine is not always a drop-in replacement. Some applications may have compatibility issues with `musl libc`.

</details>

<details>
<summary>Question: Why is cluster-admin dangerous?</summary>

The `cluster-admin` ClusterRole grants `*` (all) verbs on `*.*` (all resources in all API groups) and all non-resource URLs. This means anyone with this role can:

- Read and modify all Secrets (including credentials)
- Create, delete, and modify any workload
- Modify RBAC rules to grant themselves or others additional access
- Delete namespaces and critical system components

It should only be bound to break-glass emergency accounts, never to regular users or service accounts.

</details>
