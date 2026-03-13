# Lab 01: Pod Security Standards and Security Contexts

## Objectives

By the end of this lab, you will be able to:

- Apply Pod Security Standards (PSS) to namespaces at all three levels: Privileged, Baseline, and Restricted
- Test pod creation against each PSS level and understand the violations
- Use audit and warn modes to evaluate policy impact before enforcing
- Configure pod and container security contexts with specific security settings
- Migrate a namespace from Privileged to Restricted following a safe approach

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- Familiarity with Kubernetes pod specifications

## Estimated Time

45 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster

```bash
kind create cluster --name pss-lab --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "pss-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
Set kubectl context to "kind-pss-lab"
```

### Exercise 1.2: Create Test Namespaces

```bash
# Create namespaces for each PSS level
kubectl create namespace pss-privileged
kubectl create namespace pss-baseline
kubectl create namespace pss-restricted
kubectl create namespace pss-migration
```

---

## Part 2: Understanding Pod Security Standards Levels

### Exercise 2.1: Review the Three PSS Levels

```bash
echo "=== Pod Security Standards Levels ==="
echo ""
echo "Level       | Description"
echo "----------- | -----------"
echo "Privileged  | Unrestricted policy. Allows all pod configurations."
echo "Baseline    | Minimally restrictive. Prevents known privilege escalations."
echo "             | Blocks: privileged containers, hostNetwork, hostPID,"
echo "             |   hostIPC, hostPath volumes, certain capabilities, etc."
echo "Restricted  | Heavily restricted. Follows pod hardening best practices."
echo "             | Adds to Baseline: must run as non-root, drop ALL capabilities,"
echo "             |   read-only root filesystem recommended, seccomp required, etc."
echo ""
echo "=== Pod Security Admission Modes ==="
echo ""
echo "Mode    | Behavior"
echo "------- | --------"
echo "enforce | Rejects pods that violate the policy"
echo "audit   | Logs violations but allows the pod (recorded in audit logs)"
echo "warn    | Sends warnings to the user but allows the pod"
```

### Exercise 2.2: Apply PSS Labels to Namespaces

```bash
# Privileged: no restrictions
kubectl label namespace pss-privileged \
  pod-security.kubernetes.io/enforce=privileged \
  pod-security.kubernetes.io/warn=privileged \
  pod-security.kubernetes.io/audit=privileged

# Baseline: moderate restrictions
kubectl label namespace pss-baseline \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/enforce-version=v1.30 \
  pod-security.kubernetes.io/warn=baseline \
  pod-security.kubernetes.io/audit=baseline

# Restricted: strictest restrictions
kubectl label namespace pss-restricted \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.30 \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Verify labels
echo "=== Namespace Labels ==="
for ns in pss-privileged pss-baseline pss-restricted; do
  echo ""
  echo "--- $ns ---"
  kubectl get namespace $ns --show-labels | grep pod-security
done
```

**Expected Output:**

```
=== Namespace Labels ===

--- pss-privileged ---
pss-privileged   Active   ...   pod-security.kubernetes.io/audit=privileged,...

--- pss-baseline ---
pss-baseline     Active   ...   pod-security.kubernetes.io/audit=baseline,...

--- pss-restricted ---
pss-restricted   Active   ...   pod-security.kubernetes.io/audit=restricted,...
```

---

## Part 3: Testing Pod Creation Against Each Level

### Exercise 3.1: Create a Privileged Pod

```bash
# Define a pod spec that uses many privileged features
cat <<'EOF' > /tmp/privileged-pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  hostNetwork: true
  hostPID: true
  containers:
  - name: privileged
    image: nginx:1.27-alpine
    securityContext:
      privileged: true
      runAsUser: 0
    volumeMounts:
    - name: host-fs
      mountPath: /host
  volumes:
  - name: host-fs
    hostPath:
      path: /
EOF

echo "=== Testing privileged pod in each namespace ==="
echo ""

# Test in privileged namespace (should SUCCEED)
echo "--- Privileged Namespace ---"
kubectl apply -f /tmp/privileged-pod.yaml -n pss-privileged 2>&1
echo ""

# Test in baseline namespace (should FAIL)
echo "--- Baseline Namespace ---"
kubectl apply -f /tmp/privileged-pod.yaml -n pss-baseline 2>&1
echo ""

# Test in restricted namespace (should FAIL)
echo "--- Restricted Namespace ---"
kubectl apply -f /tmp/privileged-pod.yaml -n pss-restricted 2>&1
```

**Expected Output:**

```
=== Testing privileged pod in each namespace ===

--- Privileged Namespace ---
pod/privileged-pod created

--- Baseline Namespace ---
Error from server (Forbidden): error when creating "/tmp/privileged-pod.yaml": pods
"privileged-pod" is forbidden: violates PodSecurity "baseline:v1.30": host namespaces
(hostNetwork=true, hostPID=true), privileged (container "privileged" must not set
securityContext.privileged=true), hostPath volumes (volume "host-fs")

--- Restricted Namespace ---
Error from server (Forbidden): error when creating "/tmp/privileged-pod.yaml": pods
"privileged-pod" is forbidden: violates PodSecurity "restricted:v1.30": host namespaces
(hostNetwork=true, hostPID=true), privileged (container "privileged" must not set
securityContext.privileged=true), ...
```

### Exercise 3.2: Create a Baseline-Compatible Pod

```bash
# Define a pod that passes baseline but not restricted
cat <<'EOF' > /tmp/baseline-pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: baseline-pod
spec:
  containers:
  - name: app
    image: nginx:1.27-alpine
    # No hostNetwork, hostPID, privileged, or hostPath
    # But does NOT have all the restricted requirements
EOF

echo "=== Testing baseline pod in each namespace ==="
echo ""

echo "--- Privileged Namespace ---"
kubectl apply -f /tmp/baseline-pod.yaml -n pss-privileged 2>&1
echo ""

echo "--- Baseline Namespace ---"
kubectl apply -f /tmp/baseline-pod.yaml -n pss-baseline 2>&1
echo ""

echo "--- Restricted Namespace ---"
kubectl apply -f /tmp/baseline-pod.yaml -n pss-restricted 2>&1
```

**Expected Output:**

```
=== Testing baseline pod in each namespace ===

--- Privileged Namespace ---
pod/baseline-pod created

--- Baseline Namespace ---
pod/baseline-pod created

--- Restricted Namespace ---
Error from server (Forbidden): error when creating "/tmp/baseline-pod.yaml": pods
"baseline-pod" is forbidden: violates PodSecurity "restricted:v1.30":
allowPrivilegeEscalation != false (container "app" must set
securityContext.allowPrivilegeEscalation=false), unrestricted capabilities
(container "app" must set securityContext.capabilities.drop=["ALL"]),
runAsNonRoot != true (pod or container "app" must set securityContext.runAsNonRoot=true),
seccompProfile (pod or container "app" must set securityContext.seccompProfile.type
to "RuntimeDefault" or "Localhost")
```

### Exercise 3.3: Create a Restricted-Compatible Pod

```bash
# Define a pod that meets all restricted requirements
cat <<'EOF' > /tmp/restricted-pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: restricted-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
EOF

echo "=== Testing restricted pod in each namespace ==="
echo ""

echo "--- Privileged Namespace ---"
kubectl apply -f /tmp/restricted-pod.yaml -n pss-privileged 2>&1
echo ""

echo "--- Baseline Namespace ---"
kubectl apply -f /tmp/restricted-pod.yaml -n pss-baseline 2>&1
echo ""

echo "--- Restricted Namespace ---"
kubectl apply -f /tmp/restricted-pod.yaml -n pss-restricted 2>&1
```

**Expected Output:**

```
=== Testing restricted pod in each namespace ===

--- Privileged Namespace ---
pod/restricted-pod created

--- Baseline Namespace ---
pod/restricted-pod created

--- Restricted Namespace ---
pod/restricted-pod created
```

> **Key insight:** A pod that meets the `restricted` level will be accepted in ALL namespaces. Security policies are cumulative -- the most restrictive pod spec works everywhere.

---

## Part 4: Using Audit and Warn Modes

### Exercise 4.1: Configure a Namespace with Warn and Audit Modes

```bash
# Create a namespace that enforces baseline but warns on restricted violations
kubectl create namespace pss-gradual

kubectl label namespace pss-gradual \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/enforce-version=v1.30 \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/warn-version=v1.30 \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/audit-version=v1.30
```

### Exercise 4.2: Test with a Baseline Pod

```bash
# Create a pod that passes baseline but not restricted
# You should see warnings but the pod will be created
kubectl apply -f /tmp/baseline-pod.yaml -n pss-gradual
```

**Expected Output:**

```
Warning: would violate PodSecurity "restricted:v1.30": allowPrivilegeEscalation != false
(container "app" must set securityContext.allowPrivilegeEscalation=false), unrestricted
capabilities (container "app" must set securityContext.capabilities.drop=["ALL"]),
runAsNonRoot != true (pod or container "app" must set securityContext.runAsNonRoot=true),
seccompProfile (pod or container "app" must set securityContext.seccompProfile.type to
"RuntimeDefault" or "Localhost")
pod/baseline-pod created
```

> **Note:** The pod was created (baseline enforcement passed), but the user received warnings about restricted violations. This is the recommended approach when migrating from a less restrictive to a more restrictive policy.

### Exercise 4.3: Understand the Migration Strategy

```bash
echo "=== PSS Migration Strategy ==="
echo ""
echo "Phase 1: Monitor"
echo "  enforce = privileged (current level)"
echo "  warn    = baseline"
echo "  audit   = baseline"
echo "  -> Users see warnings, pods are created, violations logged"
echo ""
echo "Phase 2: Enforce Baseline, Monitor Restricted"
echo "  enforce = baseline"
echo "  warn    = restricted"
echo "  audit   = restricted"
echo "  -> Baseline enforced, users see restricted warnings"
echo ""
echo "Phase 3: Full Restricted"
echo "  enforce = restricted"
echo "  warn    = restricted"
echo "  audit   = restricted"
echo "  -> Full restricted enforcement"
```

---

## Part 5: Pod Security Contexts in Depth

### Exercise 5.1: Explore All Security Context Fields

```bash
# Create a pod with comprehensive security context settings
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: full-secctx-pod
  namespace: pss-restricted
spec:
  securityContext:
    # Pod-level security context
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 3000
    fsGroup: 2000
    fsGroupChangePolicy: "OnRootMismatch"
    seccompProfile:
      type: RuntimeDefault
    supplementalGroups: [4000]
  containers:
  - name: app
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      # Container-level security context
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
      # procMount and seLinuxOptions are also available
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
    volumeMounts:
    - name: data
      mountPath: /data
  volumes:
  - name: data
    emptyDir: {}
EOF

kubectl wait --for=condition=Ready pod/full-secctx-pod -n pss-restricted --timeout=30s
```

### Exercise 5.2: Verify Security Context Is Applied

```bash
# Check the effective user and group IDs
echo "=== User and Group IDs ==="
kubectl exec full-secctx-pod -n pss-restricted -- id

echo ""
echo "=== Process list ==="
kubectl exec full-secctx-pod -n pss-restricted -- ps aux

echo ""
echo "=== File ownership on mounted volume ==="
kubectl exec full-secctx-pod -n pss-restricted -- ls -la /data

echo ""
echo "=== Read-only root filesystem test ==="
kubectl exec full-secctx-pod -n pss-restricted -- sh -c 'touch /test 2>&1 || echo "BLOCKED: Cannot write to root filesystem"'

echo ""
echo "=== Writable volume test ==="
kubectl exec full-secctx-pod -n pss-restricted -- sh -c 'touch /data/test && echo "SUCCESS: Can write to mounted volume" && ls -la /data/test'
```

**Expected Output:**

```
=== User and Group IDs ===
uid=1000 gid=3000 groups=2000,3000,4000

=== Process list ===
PID   USER     TIME  COMMAND
    1 1000      0:00 sleep 3600
   12 1000      0:00 ps aux

=== File ownership on mounted volume ===
drwxrwsrwx    2 root     2000          4096 ... .
drwxr-xr-x    1 root     root          4096 ... ..

=== Read-only root filesystem test ===
BLOCKED: Cannot write to root filesystem

=== Writable volume test ===
SUCCESS: Can write to mounted volume
-rw-r--r--    1 1000     2000             0 ... /data/test
```

> **Note:** The `fsGroup: 2000` setting caused the mounted volume to be owned by group 2000, and files created in it inherit that group ownership.

### Exercise 5.3: Test Capability Dropping

```bash
# Create a pod that attempts to use capabilities
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: capabilities-test
  namespace: pss-privileged
spec:
  containers:
  - name: with-caps
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      capabilities:
        add:
        - NET_ADMIN
        - SYS_TIME
  - name: without-caps
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      capabilities:
        drop:
        - ALL
EOF

kubectl wait --for=condition=Ready pod/capabilities-test -n pss-privileged --timeout=30s

# Compare capabilities between containers
echo "=== Container WITH capabilities ==="
kubectl exec capabilities-test -n pss-privileged -c with-caps -- cat /proc/1/status | grep -i cap

echo ""
echo "=== Container WITHOUT capabilities (all dropped) ==="
kubectl exec capabilities-test -n pss-privileged -c without-caps -- cat /proc/1/status | grep -i cap
```

**Expected Output:**

```
=== Container WITH capabilities ===
CapInh: 00000000000024db
CapPrm: 00000000000024db
CapEff: 00000000000024db
CapBnd: 00000000000024db
CapAmb: 0000000000000000

=== Container WITHOUT capabilities (all dropped) ===
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 0000000000000000
CapAmb: 0000000000000000
```

> **Question:** What is the security impact of dropping ALL capabilities? Can the container still function normally for most workloads?
>
> *Hint: Most application containers do not need any Linux capabilities. Only containers that need to modify network settings, bind to privileged ports, or perform system-level operations need specific capabilities.*

---

## Part 6: Verifying PSS Dry-Run with kubectl

### Exercise 6.1: Dry-Run Label Application

```bash
# Check what would happen if we applied restricted to the default namespace
# Use --dry-run=server and --overwrite to see the effect
kubectl label --dry-run=server --overwrite namespace default \
  pod-security.kubernetes.io/enforce=restricted 2>&1
```

**Expected Output:**

```
Warning: existing pods in namespace "default" violate the new PodSecurity enforce level
"restricted:latest"
Warning: restricted-pod (and target namespace combination of "default"): ...
namespace/default labeled (server dry run)
```

### Exercise 6.2: Check Violations Before Enforcement

```bash
# Use kubectl to test which pods would violate a policy
echo "=== Pods that would violate restricted policy in pss-privileged ==="
kubectl label --dry-run=server --overwrite namespace pss-privileged \
  pod-security.kubernetes.io/enforce=restricted 2>&1 | grep "Warning:"
```

---

## Challenge Exercise

### Migrate a Namespace from Privileged to Restricted

Follow the three-phase migration process on the `pss-migration` namespace.

```bash
echo "========================================="
echo "  PSS Migration: Privileged -> Restricted"
echo "========================================="

# --- Setup: Deploy workloads in the migration namespace ---
echo ""
echo "=== Phase 0: Setup - Deploy workloads ==="
kubectl label namespace pss-migration \
  pod-security.kubernetes.io/enforce=privileged

# Deploy a non-compliant workload
cat <<'EOF' | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-app
  namespace: pss-migration
spec:
  replicas: 2
  selector:
    matchLabels:
      app: legacy
  template:
    metadata:
      labels:
        app: legacy
    spec:
      containers:
      - name: app
        image: nginx:1.27-alpine
        # No security context - will violate restricted
EOF

kubectl wait --for=condition=Available deployment/legacy-app -n pss-migration --timeout=60s
echo "Legacy workload deployed (non-compliant)"

# --- Phase 1: Add warnings for baseline ---
echo ""
echo "=== Phase 1: Warn on Baseline violations ==="
kubectl label namespace pss-migration --overwrite \
  pod-security.kubernetes.io/warn=baseline \
  pod-security.kubernetes.io/audit=baseline
echo "Labels applied. Now baseline violations will produce warnings."

# Test: re-apply the deployment (should produce no baseline warnings for this simple case)
kubectl rollout restart deployment/legacy-app -n pss-migration 2>&1

# --- Phase 2: Enforce baseline, warn on restricted ---
echo ""
echo "=== Phase 2: Enforce Baseline, Warn on Restricted ==="
kubectl label namespace pss-migration --overwrite \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/enforce-version=v1.30 \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/warn-version=v1.30 \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/audit-version=v1.30

echo "Labels updated. Baseline enforced, restricted warnings active."
echo ""

# Test: re-deploy - should succeed with restricted warnings
echo "Re-deploying legacy app (should succeed with restricted warnings):"
kubectl rollout restart deployment/legacy-app -n pss-migration 2>&1

# --- Fix the workload to be restricted-compliant ---
echo ""
echo "=== Phase 2b: Fix workload to comply with restricted ==="
cat <<'EOF' | kubectl apply -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-app
  namespace: pss-migration
spec:
  replicas: 2
  selector:
    matchLabels:
      app: legacy
  template:
    metadata:
      labels:
        app: legacy
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: app
        image: nginx:1.27-alpine
        command: ["sleep", "3600"]
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop:
            - ALL
        resources:
          requests:
            cpu: "50m"
            memory: "64Mi"
          limits:
            cpu: "200m"
            memory: "128Mi"
EOF

kubectl wait --for=condition=Available deployment/legacy-app -n pss-migration --timeout=60s
echo "Workload updated to restricted-compliant spec"

# --- Phase 3: Enforce restricted ---
echo ""
echo "=== Phase 3: Enforce Restricted ==="

# Dry-run first to check
echo "Dry-run check:"
kubectl label --dry-run=server --overwrite namespace pss-migration \
  pod-security.kubernetes.io/enforce=restricted 2>&1

echo ""
echo "Applying restricted enforcement:"
kubectl label namespace pss-migration --overwrite \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.30 \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/warn-version=v1.30 \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/audit-version=v1.30

echo ""
echo "=== Migration Complete ==="
echo "Final namespace labels:"
kubectl get namespace pss-migration --show-labels
echo ""
echo "Running pods:"
kubectl get pods -n pss-migration
```

**Expected Output (final section):**

```
=== Migration Complete ===
Final namespace labels:
NAME            STATUS   AGE   LABELS
pss-migration   Active   5m    ...,pod-security.kubernetes.io/enforce=restricted,...

Running pods:
NAME                          READY   STATUS    RESTARTS   AGE
legacy-app-xxxxxxxxxx-xxxxx   1/1     Running   0          30s
legacy-app-xxxxxxxxxx-yyyyy   1/1     Running   0          30s
```

---

## Cleanup

```bash
# Delete all test namespaces
kubectl delete namespace pss-privileged pss-baseline pss-restricted pss-gradual pss-migration --ignore-not-found

# Delete the kind cluster
kind delete cluster --name pss-lab

# Remove temporary files
rm -f /tmp/privileged-pod.yaml /tmp/baseline-pod.yaml /tmp/restricted-pod.yaml
```

---

## Summary

In this lab, you explored Pod Security Standards and security contexts in depth:

| Topic                 | What You Did                                                            |
|-----------------------|-------------------------------------------------------------------------|
| PSS Levels            | Tested Privileged, Baseline, and Restricted levels                      |
| Enforce/Warn/Audit    | Configured different modes for gradual policy rollout                   |
| Security Contexts     | Set runAsNonRoot, capabilities, readOnlyRootFilesystem, seccomp         |
| fsGroup               | Configured volume ownership with fsGroup and supplementalGroups         |
| Migration             | Followed a three-phase migration from Privileged to Restricted          |
| Dry-Run               | Used dry-run to check policy impact before enforcement                  |

Key takeaways:

- **Pod Security Standards** replace the deprecated PodSecurityPolicy and are built into Kubernetes
- **Three PSS levels** (Privileged, Baseline, Restricted) provide progressive security
- **Three modes** (enforce, warn, audit) allow gradual rollout without breaking workloads
- **Security contexts** at both pod and container levels control runtime security
- The **migration process** (warn -> enforce baseline -> fix workloads -> enforce restricted) is the safest approach
- **Dropping ALL capabilities** is a best practice for most application containers

---

## Solutions

<details>
<summary>Question: Impact of dropping ALL capabilities</summary>

Dropping ALL Linux capabilities with `capabilities.drop: ["ALL"]` removes every capability from the container process. This means the container cannot:

- Bind to ports below 1024 (NET_BIND_SERVICE)
- Change file ownership (CHOWN)
- Modify file permissions (DAC_OVERRIDE)
- Set user/group IDs (SETUID, SETGID)
- Load kernel modules (SYS_MODULE)
- Modify network interfaces (NET_ADMIN)
- Access raw sockets (NET_RAW)
- Use system calls like `ptrace` (SYS_PTRACE)

**Can the container still function normally?**

Yes, for most application workloads. Most applications:

- Listen on high ports (8080, 3000, etc.) so they don't need NET_BIND_SERVICE
- Run as a single user and don't need to change ownership
- Don't need to modify network settings
- Don't need raw socket access

If a specific capability is needed, you can selectively add it back:

```yaml
securityContext:
  capabilities:
    drop:
    - ALL
    add:
    - NET_BIND_SERVICE  # Only if the app needs port < 1024
```

This follows the principle of least privilege: drop everything, then add back only what is absolutely necessary.

</details>

<details>
<summary>Challenge: Complete Migration Checklist</summary>

When migrating a namespace from Privileged to Restricted, follow this checklist:

**Phase 1: Assessment**

- [ ] Identify all workloads in the namespace
- [ ] Add `warn=restricted` and `audit=restricted` labels
- [ ] Review warnings produced by re-deploying workloads
- [ ] Document which workloads need changes

**Phase 2: Baseline Enforcement**

- [ ] Apply `enforce=baseline` label
- [ ] Verify all workloads still run correctly
- [ ] Fix any workloads that fail baseline enforcement
- [ ] Add `warn=restricted` to see remaining gaps

**Phase 3: Workload Remediation**

- [ ] Add `securityContext.runAsNonRoot: true` to all pods
- [ ] Set `securityContext.allowPrivilegeEscalation: false` on all containers
- [ ] Add `capabilities.drop: ["ALL"]` to all containers
- [ ] Set `seccompProfile.type: RuntimeDefault` on all pods
- [ ] Add `readOnlyRootFilesystem: true` where possible
- [ ] Set resource requests and limits

**Phase 4: Restricted Enforcement**

- [ ] Run `kubectl label --dry-run=server` to verify no violations
- [ ] Apply `enforce=restricted` label
- [ ] Monitor for any issues in production
- [ ] Update CI/CD pipelines to enforce restricted-compliant manifests

</details>
