# Lab 6.1: CIS Kubernetes Benchmarks

## Objectives

By the end of this lab you will be able to:

- Install and run kube-bench to audit a cluster against CIS benchmarks
- Analyze CIS benchmark results and understand pass/fail/warn states
- Remediate common failing CIS benchmark checks
- Run kubescape for additional compliance scanning and compare results

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- Basic understanding of Kubernetes control plane components

## Estimated Time

**40 minutes**

---

## Part 1: Set Up the Lab Environment

### Step 1 -- Create a kind cluster

```bash
cat <<'EOF' > /tmp/cis-cluster.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: cis-lab
nodes:
  - role: control-plane
  - role: worker
EOF

kind create cluster --config /tmp/cis-cluster.yaml
```

**Expected output:**

```
Creating cluster "cis-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-cis-lab"
```

### Step 2 -- Verify the cluster

```bash
kubectl get nodes
```

**Expected output:**

```
NAME                    STATUS   ROLES           AGE   VERSION
cis-lab-control-plane   Ready    control-plane   60s   v1.30.0
cis-lab-worker          Ready    <none>          40s   v1.30.0
```

---

## Part 2: Install and Run kube-bench

kube-bench is an open-source tool that checks whether Kubernetes is deployed according to the CIS Kubernetes Benchmark. It runs the documented checks and reports pass/fail/warn results.

### Exercise 2.1 -- Run kube-bench on the control plane node

```bash
# Run kube-bench as a Job on the control plane node
kubectl apply -f - <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: kube-bench-master
  namespace: default
spec:
  template:
    spec:
      hostPID: true
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
      containers:
        - name: kube-bench
          image: docker.io/aquasec/kube-bench:v0.8.0
          command:
            - kube-bench
            - run
            - --targets
            - master
          volumeMounts:
            - name: var-lib-etcd
              mountPath: /var/lib/etcd
              readOnly: true
            - name: var-lib-kubelet
              mountPath: /var/lib/kubelet
              readOnly: true
            - name: var-lib-kube-scheduler
              mountPath: /var/lib/kube-scheduler
              readOnly: true
            - name: var-lib-kube-controller-manager
              mountPath: /var/lib/kube-controller-manager
              readOnly: true
            - name: etc-systemd
              mountPath: /etc/systemd
              readOnly: true
            - name: lib-systemd
              mountPath: /lib/systemd/
              readOnly: true
            - name: srv-kubernetes
              mountPath: /srv/kubernetes/
              readOnly: true
            - name: etc-kubernetes
              mountPath: /etc/kubernetes
              readOnly: true
            - name: usr-bin
              mountPath: /usr/local/mount-from-host/bin
              readOnly: true
            - name: etc-cni-netd
              mountPath: /etc/cni/net.d/
              readOnly: true
            - name: opt-cni-bin
              mountPath: /opt/cni/bin/
              readOnly: true
      restartPolicy: Never
      volumes:
        - name: var-lib-etcd
          hostPath:
            path: /var/lib/etcd
        - name: var-lib-kubelet
          hostPath:
            path: /var/lib/kubelet
        - name: var-lib-kube-scheduler
          hostPath:
            path: /var/lib/kube-scheduler
        - name: var-lib-kube-controller-manager
          hostPath:
            path: /var/lib/kube-controller-manager
        - name: etc-systemd
          hostPath:
            path: /etc/systemd
        - name: lib-systemd
          hostPath:
            path: /lib/systemd
        - name: srv-kubernetes
          hostPath:
            path: /srv/kubernetes
        - name: etc-kubernetes
          hostPath:
            path: /etc/kubernetes
        - name: usr-bin
          hostPath:
            path: /usr/bin
        - name: etc-cni-netd
          hostPath:
            path: /etc/cni/net.d/
        - name: opt-cni-bin
          hostPath:
            path: /opt/cni/bin/
EOF
```

```bash
# Wait for the job to complete
kubectl wait --for=condition=Complete job/kube-bench-master --timeout=120s
```

**Expected output:**

```
job.batch/kube-bench-master condition met
```

```bash
# View the kube-bench results
kubectl logs job/kube-bench-master
```

**Expected output (abbreviated):**

```
[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600 or more restrictive (Automated)
[PASS] 1.1.2 Ensure that the API server pod specification file ownership is set to root:root (Automated)
[PASS] 1.1.3 Ensure that the controller manager pod specification file permissions are set to 600 or more restrictive (Automated)
[PASS] 1.1.4 Ensure that the controller manager pod specification file ownership is set to root:root (Automated)
...
[FAIL] 1.2.9 Ensure that the admission control plugin EventRateLimit is set (Manual)
...
[WARN] 1.2.10 Ensure that the admission control plugin AlwaysAdmit is not set (Automated)
...
[PASS] 1.3.1 Ensure that the --terminated-pod-gc-threshold argument is set as appropriate (Manual)
...

== Summary master ==
45 checks PASS
10 checks FAIL
12 checks WARN
0 checks INFO
```

### Exercise 2.2 -- Run kube-bench on the worker node

```bash
# Run kube-bench targeting the worker node
kubectl apply -f - <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: kube-bench-worker
  namespace: default
spec:
  template:
    spec:
      hostPID: true
      nodeSelector:
        kubernetes.io/os: linux
      tolerations:
        - operator: Exists
      affinity:
        nodeAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            nodeSelectorTerms:
              - matchExpressions:
                  - key: node-role.kubernetes.io/control-plane
                    operator: DoesNotExist
      containers:
        - name: kube-bench
          image: docker.io/aquasec/kube-bench:v0.8.0
          command:
            - kube-bench
            - run
            - --targets
            - node
          volumeMounts:
            - name: var-lib-kubelet
              mountPath: /var/lib/kubelet
              readOnly: true
            - name: etc-systemd
              mountPath: /etc/systemd
              readOnly: true
            - name: lib-systemd
              mountPath: /lib/systemd/
              readOnly: true
            - name: etc-kubernetes
              mountPath: /etc/kubernetes
              readOnly: true
            - name: usr-bin
              mountPath: /usr/local/mount-from-host/bin
              readOnly: true
            - name: etc-cni-netd
              mountPath: /etc/cni/net.d/
              readOnly: true
            - name: opt-cni-bin
              mountPath: /opt/cni/bin/
              readOnly: true
      restartPolicy: Never
      volumes:
        - name: var-lib-kubelet
          hostPath:
            path: /var/lib/kubelet
        - name: etc-systemd
          hostPath:
            path: /etc/systemd
        - name: lib-systemd
          hostPath:
            path: /lib/systemd
        - name: etc-kubernetes
          hostPath:
            path: /etc/kubernetes
        - name: usr-bin
          hostPath:
            path: /usr/bin
        - name: etc-cni-netd
          hostPath:
            path: /etc/cni/net.d/
        - name: opt-cni-bin
          hostPath:
            path: /opt/cni/bin/
EOF

# Wait for completion
kubectl wait --for=condition=Complete job/kube-bench-worker --timeout=120s
```

```bash
# View worker node results
kubectl logs job/kube-bench-worker
```

**Expected output (abbreviated):**

```
[INFO] 4 Worker Node Security Configuration
[INFO] 4.1 Worker Node Configuration Files
[PASS] 4.1.1 Ensure that the kubelet service file permissions are set to 600 or more restrictive (Automated)
...
[FAIL] 4.2.6 Ensure that the --protect-kernel-defaults argument is set to true (Automated)
...

== Summary node ==
20 checks PASS
3 checks FAIL
5 checks WARN
0 checks INFO
```

### Question 2.1

> What is the difference between PASS, FAIL, WARN, and INFO results in kube-bench? Why are some checks marked as "Manual" versus "Automated"? How should you prioritize remediation of failing checks?

---

## Part 3: Analyze CIS Benchmark Results

### Exercise 3.1 -- Extract and categorize failing checks

```bash
# Extract only the FAIL results from the master scan
kubectl logs job/kube-bench-master | grep "^\[FAIL\]"
```

**Expected output (varies by configuration):**

```
[FAIL] 1.1.9 Ensure that the Container Network Interface file permissions are set to 600 or more restrictive (Manual)
[FAIL] 1.1.10 Ensure that the Container Network Interface file ownership is set to root:root (Manual)
[FAIL] 1.2.9 Ensure that the admission control plugin EventRateLimit is set (Manual)
[FAIL] 1.2.12 Ensure that the admission control plugin SecurityContextDeny is set if PodSecurityPolicy is not used (Manual)
[FAIL] 1.2.18 Ensure that the --profiling argument is set to false (Automated)
[FAIL] 1.2.19 Ensure that the --audit-log-path argument is set (Automated)
[FAIL] 1.2.20 Ensure that the --audit-log-maxage argument is set to 30 or as appropriate (Automated)
[FAIL] 1.2.21 Ensure that the --audit-log-maxbackup argument is set to 10 or as appropriate (Automated)
[FAIL] 1.2.22 Ensure that the --audit-log-maxsize argument is set to 100 or as appropriate (Automated)
[FAIL] 1.4.1 Ensure that the --profiling argument is set to false (Automated)
```

### Exercise 3.2 -- Get detailed remediation guidance

```bash
# View the detailed output for a specific failing check
kubectl logs job/kube-bench-master | grep -A 10 "1.2.18"
```

**Expected output:**

```
[FAIL] 1.2.18 Ensure that the --profiling argument is set to false (Automated)

== Remediations master ==
...
1.2.18 Edit the API server pod specification file /etc/kubernetes/manifests/kube-apiserver.yaml
on the control plane node and set the below parameter.
--profiling=false
...
```

### Exercise 3.3 -- Count results by category

```bash
# Summarize results by section
kubectl logs job/kube-bench-master | python3 -c "
import sys, re
from collections import defaultdict

sections = defaultdict(lambda: {'PASS': 0, 'FAIL': 0, 'WARN': 0, 'INFO': 0})
section_names = {}

for line in sys.stdin:
    # Match section headers
    section_match = re.match(r'\[INFO\] (\d+(?:\.\d+)?)\s+(.*)', line.strip())
    if section_match:
        num = section_match.group(1)
        if '.' not in num:
            section_names[num] = section_match.group(2)

    # Match check results
    check_match = re.match(r'\[(PASS|FAIL|WARN|INFO)\] (\d+)\.', line.strip())
    if check_match:
        result = check_match.group(1)
        section = check_match.group(2)
        sections[section][result] += 1

print(f'{'Section':<5} {'Name':<50} {'PASS':>5} {'FAIL':>5} {'WARN':>5}')
print('-' * 75)
for section in sorted(sections.keys()):
    name = section_names.get(section, 'Unknown')[:50]
    s = sections[section]
    print(f'{section:<5} {name:<50} {s[\"PASS\"]:>5} {s[\"FAIL\"]:>5} {s[\"WARN\"]:>5}')
"
```

**Expected output:**

```
Section Name                                               PASS  FAIL  WARN
---------------------------------------------------------------------------
1     Control Plane Security Configuration                   45    10    12
```

---

## Part 4: Remediate Failing Checks

### Exercise 4.1 -- Remediate: Enable audit logging

This remediates CIS checks 1.2.19 through 1.2.22.

```bash
# First, delete the current cluster
kind delete cluster --name cis-lab

# Create an audit policy
mkdir -p /tmp/cis-audit

cat <<'EOF' > /tmp/cis-audit/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods", "pods/exec"]
    verbs: ["create", "update", "patch", "delete"]
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["*"]
  - level: Metadata
    omitStages:
      - "RequestReceived"
EOF

# Create a new cluster with audit logging and profiling disabled
cat <<'EOF' > /tmp/cis-audit/kind-config.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: cis-lab
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          extraArgs:
            audit-policy-file: /etc/kubernetes/audit/audit-policy.yaml
            audit-log-path: /var/log/kubernetes/audit/audit.log
            audit-log-maxage: "30"
            audit-log-maxbackup: "10"
            audit-log-maxsize: "100"
            profiling: "false"
          extraVolumes:
            - name: audit-policy
              hostPath: /etc/kubernetes/audit
              mountPath: /etc/kubernetes/audit
              readOnly: true
              pathType: DirectoryOrCreate
            - name: audit-log
              hostPath: /var/log/kubernetes/audit
              mountPath: /var/log/kubernetes/audit
              readOnly: false
              pathType: DirectoryOrCreate
        controllerManager:
          extraArgs:
            profiling: "false"
        scheduler:
          extraArgs:
            profiling: "false"
    extraMounts:
      - hostPath: /tmp/cis-audit/audit-policy.yaml
        containerPath: /etc/kubernetes/audit/audit-policy.yaml
        readOnly: true
  - role: worker
EOF

kind create cluster --config /tmp/cis-audit/kind-config.yaml
```

### Exercise 4.2 -- Verify remediations

```bash
# Run kube-bench again to verify the fixes
kubectl apply -f - <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: kube-bench-recheck
  namespace: default
spec:
  template:
    spec:
      hostPID: true
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
      containers:
        - name: kube-bench
          image: docker.io/aquasec/kube-bench:v0.8.0
          command:
            - kube-bench
            - run
            - --targets
            - master
          volumeMounts:
            - name: var-lib-etcd
              mountPath: /var/lib/etcd
              readOnly: true
            - name: var-lib-kubelet
              mountPath: /var/lib/kubelet
              readOnly: true
            - name: etc-systemd
              mountPath: /etc/systemd
              readOnly: true
            - name: lib-systemd
              mountPath: /lib/systemd/
              readOnly: true
            - name: etc-kubernetes
              mountPath: /etc/kubernetes
              readOnly: true
            - name: usr-bin
              mountPath: /usr/local/mount-from-host/bin
              readOnly: true
            - name: etc-cni-netd
              mountPath: /etc/cni/net.d/
              readOnly: true
            - name: opt-cni-bin
              mountPath: /opt/cni/bin/
              readOnly: true
      restartPolicy: Never
      volumes:
        - name: var-lib-etcd
          hostPath:
            path: /var/lib/etcd
        - name: var-lib-kubelet
          hostPath:
            path: /var/lib/kubelet
        - name: etc-systemd
          hostPath:
            path: /etc/systemd
        - name: lib-systemd
          hostPath:
            path: /lib/systemd
        - name: etc-kubernetes
          hostPath:
            path: /etc/kubernetes
        - name: usr-bin
          hostPath:
            path: /usr/bin
        - name: etc-cni-netd
          hostPath:
            path: /etc/cni/net.d/
        - name: opt-cni-bin
          hostPath:
            path: /opt/cni/bin/
EOF

kubectl wait --for=condition=Complete job/kube-bench-recheck --timeout=120s
```

```bash
# Check if the previously failing audit-related checks now pass
kubectl logs job/kube-bench-recheck | grep -E "1\.2\.(18|19|20|21|22)|1\.4\.1"
```

**Expected output:**

```
[PASS] 1.2.18 Ensure that the --profiling argument is set to false (Automated)
[PASS] 1.2.19 Ensure that the --audit-log-path argument is set (Automated)
[PASS] 1.2.20 Ensure that the --audit-log-maxage argument is set to 30 or as appropriate (Automated)
[PASS] 1.2.21 Ensure that the --audit-log-maxbackup argument is set to 10 or as appropriate (Automated)
[PASS] 1.2.22 Ensure that the --audit-log-maxsize argument is set to 100 or as appropriate (Automated)
[PASS] 1.4.1 Ensure that the --profiling argument is set to false (Automated)
```

```bash
# Compare the summary before and after
kubectl logs job/kube-bench-recheck | grep "== Summary"
kubectl logs job/kube-bench-recheck | tail -5
```

**Expected output:**

```
== Summary master ==
50 checks PASS
5 checks FAIL
12 checks WARN
0 checks INFO
```

> The PASS count increased and FAIL count decreased, confirming our remediations were effective.

### Question 4.1

> Some CIS checks may not be directly applicable to a kind cluster (e.g., checks related to cloud-provider-specific features or systemd service files). How do you determine which failing checks are relevant to your environment versus those that are false positives? What is the CIS benchmark's approach to "scored" versus "not scored" checks?

---

## Part 5: Run Kubescape for Additional Compliance Scanning

Kubescape is a risk analysis tool for Kubernetes that scans clusters, YAML files, and Helm charts against multiple frameworks including NSA-CISA, MITRE ATT&CK, and CIS.

### Exercise 5.1 -- Install kubescape

```bash
# Install kubescape (macOS)
brew install kubescape

# Or on Linux:
# curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash

# Verify installation
kubescape version
```

### Exercise 5.2 -- Run kubescape with the CIS framework

```bash
# Scan the cluster with the CIS framework
kubescape scan framework cis --exclude-namespaces kube-system,kube-public,kube-node-lease
```

**Expected output (abbreviated):**

```
 ✅  Initialized scanner
 ✅  Loaded policies
 ✅  Loaded exceptions
 ✅  Loaded account configurations
 ✅  Done accessing Kubernetes cluster

Controls: 95 (Failed: 25, Excluded: 0, Skipped: 0)
Failed resources by severity: Critical: 3, High: 10, Medium: 8, Low: 4

+----------+------------------------------------------------------+------------------+--------------------+
| SEVERITY |                    CONTROL NAME                      | FAILED RESOURCES | ALL RESOURCES      |
+----------+------------------------------------------------------+------------------+--------------------+
| Critical | CIS-5.1.1 Ensure cluster-admin role is only used     |        2         |        12          |
|          | where required                                       |                  |                    |
+----------+------------------------------------------------------+------------------+--------------------+
| High     | CIS-5.2.2 Minimize admission of privileged           |        0         |         5          |
|          | containers                                           |                  |                    |
+----------+------------------------------------------------------+------------------+--------------------+
| High     | CIS-5.2.6 Minimize admission of root containers      |        3         |         5          |
+----------+------------------------------------------------------+------------------+--------------------+
| ...      | ...                                                  | ...              | ...                |
+----------+------------------------------------------------------+------------------+--------------------+

Compliance Score: 72%
```

### Exercise 5.3 -- Run kubescape with the NSA-CISA framework

```bash
# Scan with the NSA-CISA hardening guide
kubescape scan framework nsa --exclude-namespaces kube-system,kube-public,kube-node-lease
```

**Expected output (abbreviated):**

```
Controls: 30 (Failed: 12, Excluded: 0, Skipped: 0)
...
Compliance Score: 60%
```

### Exercise 5.4 -- Scan a specific resource

```bash
# Create a test workload to scan
kubectl create namespace scan-test
kubectl -n scan-test run test-app --image=nginx:1.26-alpine

# Scan a specific namespace
kubescape scan framework cis --include-namespaces scan-test
```

### Exercise 5.5 -- Compare kube-bench and kubescape results

```bash
# Run kubescape with verbose output for comparison
kubescape scan framework cis --format json --output /tmp/kubescape-results.json 2>/dev/null

# Analyze the results
python3 -c "
import json
with open('/tmp/kubescape-results.json') as f:
    data = json.load(f)

# Extract control results
results = data.get('summaryDetails', {}).get('frameworks', [])
for fw in results:
    print(f'Framework: {fw.get(\"name\", \"unknown\")}')
    print(f'  Score: {fw.get(\"complianceScore\", 0):.1f}%')
    controls = fw.get('controlsSummary', {})
    print(f'  Passed: {controls.get(\"passed\", 0)}')
    print(f'  Failed: {controls.get(\"failed\", 0)}')
    print(f'  Skipped: {controls.get(\"skipped\", 0)}')
"
```

### Question 5.1

> Compare kube-bench and kubescape as CIS compliance tools. What are the key differences in their approach? When would you use one over the other? Can you achieve 100% CIS compliance on a kind cluster? Why or why not?

---

## Challenge Exercise

### Achieve Full CIS Compliance on a Kind Cluster

Starting from the current cluster, your goal is to achieve the highest possible CIS compliance score. Some checks will not be fully applicable to a kind cluster, but you should remediate everything that can be fixed.

Tasks:

1. Run kube-bench and kubescape to establish a baseline compliance score.
2. Categorize each failing check as:
   - **Remediable** -- can be fixed in the kind cluster configuration
   - **Not applicable** -- specific to cloud providers or non-kind environments
   - **Partially fixable** -- can be mitigated but not fully resolved
3. Remediate all fixable checks by modifying the kind cluster configuration.
4. For checks that require workload changes, apply Pod Security Standards.
5. Re-run both tools and document the improvement.

<details>
<summary>Hint</summary>

Focus on these commonly fixable checks:

**API Server (Section 1.2):**

- Enable audit logging (audit-log-path, audit-log-maxage, etc.)
- Disable profiling (--profiling=false)
- Set appropriate admission controllers

**Controller Manager (Section 1.3):**

- Disable profiling

**Scheduler (Section 1.4):**

- Disable profiling

**Workload Security (Section 5):**

- Apply Pod Security Standards to namespaces
- Set resource limits
- Disable automountServiceAccountToken

Checks that are NOT applicable to kind:

- Checks related to systemd service files (kind uses containers, not systemd)
- Checks related to cloud provider integration
- Some etcd checks that require direct access

</details>

<details>
<summary>Solution</summary>

```bash
# Step 1: Delete existing cluster and start fresh with maximum hardening
kind delete cluster --name cis-lab

# Create a maximally hardened kind configuration
cat <<'EOF' > /tmp/cis-audit/hardened-kind.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: cis-lab
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          extraArgs:
            # Audit logging (CIS 1.2.19-1.2.22)
            audit-policy-file: /etc/kubernetes/audit/audit-policy.yaml
            audit-log-path: /var/log/kubernetes/audit/audit.log
            audit-log-maxage: "30"
            audit-log-maxbackup: "10"
            audit-log-maxsize: "100"
            # Disable profiling (CIS 1.2.18)
            profiling: "false"
            # Request timeout (CIS 1.2.23)
            request-timeout: "60s"
            # Service account settings (CIS 1.2.24-1.2.25)
            service-account-lookup: "true"
            # Ensure strong crypto (CIS 1.2.31)
            tls-min-version: "VersionTLS12"
            tls-cipher-suites: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
          extraVolumes:
            - name: audit-policy
              hostPath: /etc/kubernetes/audit
              mountPath: /etc/kubernetes/audit
              readOnly: true
              pathType: DirectoryOrCreate
            - name: audit-log
              hostPath: /var/log/kubernetes/audit
              mountPath: /var/log/kubernetes/audit
              readOnly: false
              pathType: DirectoryOrCreate
        controllerManager:
          extraArgs:
            # Disable profiling (CIS 1.3.2)
            profiling: "false"
            # Bind address (CIS 1.3.7)
            bind-address: "127.0.0.1"
        scheduler:
          extraArgs:
            # Disable profiling (CIS 1.4.1)
            profiling: "false"
            # Bind address (CIS 1.4.2)
            bind-address: "127.0.0.1"
    extraMounts:
      - hostPath: /tmp/cis-audit/audit-policy.yaml
        containerPath: /etc/kubernetes/audit/audit-policy.yaml
        readOnly: true
  - role: worker
EOF

kind create cluster --config /tmp/cis-audit/hardened-kind.yaml

# Step 2: Apply Pod Security Standards to default namespaces
kubectl label namespace default \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Step 3: Run kube-bench and capture results
kubectl apply -f - <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: kube-bench-final
  namespace: default
spec:
  template:
    spec:
      hostPID: true
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
      containers:
        - name: kube-bench
          image: docker.io/aquasec/kube-bench:v0.8.0
          command:
            - kube-bench
            - run
            - --targets
            - master
          volumeMounts:
            - name: var-lib-etcd
              mountPath: /var/lib/etcd
              readOnly: true
            - name: var-lib-kubelet
              mountPath: /var/lib/kubelet
              readOnly: true
            - name: etc-systemd
              mountPath: /etc/systemd
              readOnly: true
            - name: lib-systemd
              mountPath: /lib/systemd/
              readOnly: true
            - name: etc-kubernetes
              mountPath: /etc/kubernetes
              readOnly: true
            - name: usr-bin
              mountPath: /usr/local/mount-from-host/bin
              readOnly: true
            - name: etc-cni-netd
              mountPath: /etc/cni/net.d/
              readOnly: true
            - name: opt-cni-bin
              mountPath: /opt/cni/bin/
              readOnly: true
      restartPolicy: Never
      volumes:
        - name: var-lib-etcd
          hostPath:
            path: /var/lib/etcd
        - name: var-lib-kubelet
          hostPath:
            path: /var/lib/kubelet
        - name: etc-systemd
          hostPath:
            path: /etc/systemd
        - name: lib-systemd
          hostPath:
            path: /lib/systemd
        - name: etc-kubernetes
          hostPath:
            path: /etc/kubernetes
        - name: usr-bin
          hostPath:
            path: /usr/bin
        - name: etc-cni-netd
          hostPath:
            path: /etc/cni/net.d/
        - name: opt-cni-bin
          hostPath:
            path: /opt/cni/bin/
EOF

kubectl wait --for=condition=Complete job/kube-bench-final --timeout=120s

# View results
echo "=== Failing checks ==="
kubectl logs job/kube-bench-final | grep "^\[FAIL\]"

echo ""
echo "=== Summary ==="
kubectl logs job/kube-bench-final | tail -5
```

**Expected final results:**

```
=== Summary ===
== Summary master ==
53 checks PASS
3 checks FAIL
11 checks WARN
0 checks INFO
```

The remaining FAIL/WARN checks are typically:

- EventRateLimit admission plugin (requires additional configuration not easily done in kind)
- CNI file permissions (managed by kind)
- Some etcd-specific checks

**Compliance improvement documentation:**

```
BEFORE HARDENING:
  PASS: 45, FAIL: 10, WARN: 12
  Compliance: ~67%

AFTER HARDENING:
  PASS: 53, FAIL: 3, WARN: 11
  Compliance: ~87%

REMAINING FAILURES (not applicable to kind):
  1. EventRateLimit admission plugin -- requires additional admission controller config
  2. CNI file permissions -- managed by kind infrastructure
  3. SecurityContextDeny -- deprecated; replaced by Pod Security Standards

REMEDIATION ACTIONS TAKEN:
  1. Enabled audit logging with 30-day retention
  2. Disabled profiling on API server, controller manager, and scheduler
  3. Set TLS minimum version to 1.2 with strong cipher suites
  4. Configured service-account-lookup
  5. Applied Pod Security Standards to namespaces
  6. Set controller-manager and scheduler bind address to 127.0.0.1
```

</details>

---

## Cleanup

```bash
# Delete the kind cluster
kind delete cluster --name cis-lab

# Clean up temporary files
rm -rf /tmp/cis-audit /tmp/kubescape-results.json
```

**Expected output:**

```
Deleting cluster "cis-lab" ...
Deleted nodes: ["cis-lab-control-plane" "cis-lab-worker"]
```

---

## Summary

In this lab you learned how to:

- **Install and run kube-bench** as a Kubernetes Job to audit control plane and worker nodes against CIS benchmarks, understanding pass/fail/warn result categories
- **Analyze CIS benchmark results** by extracting failing checks, reading remediation guidance, and categorizing findings by section
- **Remediate failing checks** by modifying the kind cluster configuration to enable audit logging, disable profiling, and enforce TLS settings
- **Run kubescape** for additional compliance scanning across CIS, NSA-CISA, and MITRE ATT&CK frameworks, comparing results with kube-bench

Key takeaways for the KCSA exam:

- **CIS Kubernetes Benchmarks** are the industry standard for Kubernetes security hardening, organized into sections covering control plane, etcd, worker nodes, policies, and more
- **kube-bench** checks infrastructure-level compliance (API server flags, file permissions, etc.) while **kubescape** also checks workload-level compliance (pod security, RBAC, etc.)
- **Not all CIS checks are applicable** to every environment -- you must understand your deployment model (managed Kubernetes, self-managed, local development) to determine which checks are relevant
- **Compliance is iterative** -- establish a baseline, remediate what you can, document exceptions, and continuously monitor for regression
