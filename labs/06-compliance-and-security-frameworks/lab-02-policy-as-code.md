# Lab 6.2: Policy as Code

## Objectives

By the end of this lab you will be able to:

- Install and configure Kyverno and OPA Gatekeeper as policy engines
- Create policies that map to compliance requirements
- Test policy enforcement with both compliant and non-compliant resources
- Generate compliance reports from policy results

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- `helm` CLI installed (v3.12+)
- Familiarity with Kubernetes admission control (Lab 5.1 recommended)

## Estimated Time

**35 minutes**

---

## Part 1: Set Up the Lab Environment

### Step 1 -- Create a kind cluster

```bash
cat <<'EOF' > /tmp/policy-cluster.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: policy-lab
nodes:
  - role: control-plane
  - role: worker
EOF

kind create cluster --config /tmp/policy-cluster.yaml
```

**Expected output:**

```
Creating cluster "policy-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-policy-lab"
```

### Step 2 -- Create test namespaces

```bash
kubectl create namespace compliance-test
kubectl create namespace production
kubectl create namespace development
```

---

## Part 2: Install Kyverno

Kyverno uses Kubernetes-native YAML to define policies, making it accessible without learning a new language.

### Exercise 2.1 -- Install Kyverno via Helm

```bash
# Add the Kyverno Helm repository
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update

# Install Kyverno
helm install kyverno kyverno/kyverno \
  --namespace kyverno \
  --create-namespace \
  --set admissionController.replicas=1 \
  --set backgroundController.replicas=1 \
  --set cleanupController.replicas=1 \
  --set reportsController.replicas=1
```

```bash
# Wait for Kyverno to be ready
kubectl -n kyverno wait --for=condition=Ready pod -l app.kubernetes.io/component=admission-controller --timeout=120s
```

**Expected output:**

```
pod/kyverno-admission-controller-xxxxx-yyyyy condition met
```

### Exercise 2.2 -- Verify Kyverno CRDs are installed

```bash
# List Kyverno Custom Resource Definitions
kubectl get crd | grep kyverno
```

**Expected output:**

```
admissionreports.kyverno.io                    ...
backgroundscanreports.kyverno.io               ...
cleanuppolicies.kyverno.io                     ...
clusteradmissionreports.kyverno.io             ...
clusterbackgroundscanreports.kyverno.io        ...
clustercleanuppolicies.kyverno.io              ...
clusterpolicies.kyverno.io                     ...
globalcontextentries.kyverno.io                ...
policies.kyverno.io                            ...
policyexceptions.kyverno.io                    ...
updaterequests.kyverno.io                      ...
```

---

## Part 3: Install OPA Gatekeeper (Side-by-Side Comparison)

OPA Gatekeeper uses the Rego language for policy definitions. It is built on the Open Policy Agent (OPA) engine.

### Exercise 3.1 -- Install Gatekeeper via Helm

```bash
# Add the Gatekeeper Helm repository
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm repo update

# Install Gatekeeper
helm install gatekeeper gatekeeper/gatekeeper \
  --namespace gatekeeper-system \
  --create-namespace \
  --set replicas=1 \
  --set audit.replicas=1
```

```bash
# Wait for Gatekeeper to be ready
kubectl -n gatekeeper-system wait --for=condition=Ready pod -l control-plane=controller-manager --timeout=120s
```

**Expected output:**

```
pod/gatekeeper-controller-manager-xxxxx condition met
```

```bash
# Verify Gatekeeper CRDs
kubectl get crd | grep gatekeeper
```

**Expected output:**

```
assign.mutations.gatekeeper.sh                 ...
assignmetadata.mutations.gatekeeper.sh         ...
configs.config.gatekeeper.sh                   ...
constraintpodstatuses.status.gatekeeper.sh     ...
constrainttemplatepodstatuses.status.gatekeeper.sh ...
constrainttemplates.templates.gatekeeper.sh    ...
expansiontemplate.expansion.gatekeeper.sh      ...
modifyset.mutations.gatekeeper.sh              ...
mutatorpodstatuses.status.gatekeeper.sh        ...
providers.externaldata.gatekeeper.sh           ...
```

---

## Part 4: Create Policies Matching Compliance Requirements

We will create equivalent policies in both Kyverno and Gatekeeper to compare the two approaches.

### Exercise 4.1 -- Kyverno: Require resource limits (CIS 5.4.1 equivalent)

```bash
# Kyverno policy: Require resource limits
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kyverno-require-limits
  annotations:
    policies.kyverno.io/title: Require Resource Limits
    policies.kyverno.io/description: >-
      Enforces CIS 5.4.1: Ensure that resource limits are set on containers.
      This prevents resource exhaustion and ensures fair scheduling.
    policies.kyverno.io/category: CIS Kubernetes Benchmark
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-cpu-memory-limits
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - compliance-test
                - production
      validate:
        message: >-
          CIS 5.4.1: CPU and memory limits are required for all containers.
          Set spec.containers[*].resources.limits.cpu and
          spec.containers[*].resources.limits.memory.
        pattern:
          spec:
            containers:
              - resources:
                  limits:
                    cpu: "?*"
                    memory: "?*"
                  requests:
                    cpu: "?*"
                    memory: "?*"
EOF
```

### Exercise 4.2 -- Gatekeeper: Require resource limits (same requirement)

```bash
# Step 1: Create the ConstraintTemplate (defines the policy logic in Rego)
kubectl apply -f - <<'EOF'
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequiredresources
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredResources
      validation:
        openAPIV3Schema:
          type: object
          properties:
            limits:
              type: array
              items:
                type: string
            requests:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredresources

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          provided := {resource_type | container.resources.limits[resource_type]}
          required := {resource_type | resource_type := input.parameters.limits[_]}
          missing := required - provided
          count(missing) > 0
          msg := sprintf("Container <%v> is missing resource limits: %v", [container.name, missing])
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          provided := {resource_type | container.resources.requests[resource_type]}
          required := {resource_type | resource_type := input.parameters.requests[_]}
          missing := required - provided
          count(missing) > 0
          msg := sprintf("Container <%v> is missing resource requests: %v", [container.name, missing])
        }
EOF

# Wait for the ConstraintTemplate to be established
sleep 5

# Step 2: Create the Constraint (applies the policy with parameters)
kubectl apply -f - <<'EOF'
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredResources
metadata:
  name: gatekeeper-require-limits
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    namespaces:
      - development
  parameters:
    limits:
      - cpu
      - memory
    requests:
      - cpu
      - memory
EOF
```

### Exercise 4.3 -- Kyverno: Disallow running as root (CIS 5.2.6)

```bash
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kyverno-disallow-root
  annotations:
    policies.kyverno.io/title: Disallow Running as Root
    policies.kyverno.io/description: >-
      Enforces CIS 5.2.6: Containers must not run as root.
    policies.kyverno.io/category: CIS Kubernetes Benchmark
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-run-as-non-root
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - compliance-test
                - production
      validate:
        message: >-
          CIS 5.2.6: Containers must not run as root. Set
          spec.securityContext.runAsNonRoot to true or
          spec.containers[*].securityContext.runAsNonRoot to true.
        anyPattern:
          - spec:
              securityContext:
                runAsNonRoot: true
          - spec:
              containers:
                - securityContext:
                    runAsNonRoot: true
EOF
```

### Exercise 4.4 -- Kyverno: Require non-default ServiceAccount (CIS 5.1.5)

```bash
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kyverno-disallow-default-sa
  annotations:
    policies.kyverno.io/title: Disallow Default ServiceAccount
    policies.kyverno.io/description: >-
      Enforces CIS 5.1.5: Pods should not use the default ServiceAccount.
      Using dedicated ServiceAccounts allows fine-grained RBAC control.
    policies.kyverno.io/category: CIS Kubernetes Benchmark
    policies.kyverno.io/severity: medium
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: disallow-default-sa
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - production
      validate:
        message: >-
          CIS 5.1.5: Using the 'default' ServiceAccount is not allowed in
          production. Create a dedicated ServiceAccount for your workload.
        pattern:
          spec:
            serviceAccountName: "!default"
EOF
```

### Exercise 4.5 -- Kyverno: Require read-only root filesystem

```bash
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kyverno-readonly-rootfs
  annotations:
    policies.kyverno.io/title: Require Read-Only Root Filesystem
    policies.kyverno.io/description: >-
      Containers should use a read-only root filesystem to prevent
      write-based attacks and ensure immutability.
    policies.kyverno.io/category: Pod Security
    policies.kyverno.io/severity: medium
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-readonly-rootfs
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - compliance-test
                - production
      validate:
        message: >-
          Containers must set securityContext.readOnlyRootFilesystem to true.
        pattern:
          spec:
            containers:
              - securityContext:
                  readOnlyRootFilesystem: true
EOF
```

```bash
# List all Kyverno policies
kubectl get clusterpolicies
```

**Expected output:**

```
NAME                           ADMISSION   BACKGROUND   VALIDATE ACTION   READY   AGE     MESSAGE
kyverno-disallow-default-sa    true        true         Enforce           True    30s     Ready
kyverno-disallow-root          true        true         Enforce           True    45s     Ready
kyverno-readonly-rootfs        true        true         Enforce           True    10s     Ready
kyverno-require-limits         true        true         Enforce           True    60s     Ready
```

---

## Part 5: Test Policy Enforcement

### Exercise 5.1 -- Test with a non-compliant resource (Kyverno)

```bash
# Try to create a pod that violates multiple policies
kubectl -n compliance-test apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: non-compliant-pod
spec:
  containers:
    - name: app
      image: nginx:1.26-alpine
      command: ["sleep", "3600"]
EOF
```

**Expected output:**

```
Error from server: error when creating "STDIN": admission webhook "validate.kyverno.svc-fail"
denied the request:

resource Pod/compliance-test/non-compliant-pod was blocked due to the following policies

kyverno-disallow-root:
  require-run-as-non-root: 'validation error: CIS 5.2.6: Containers must not run as root.
    ...'
kyverno-readonly-rootfs:
  require-readonly-rootfs: 'validation error: Containers must set
    securityContext.readOnlyRootFilesystem to true. ...'
kyverno-require-limits:
  require-cpu-memory-limits: 'validation error: CIS 5.4.1: CPU and memory limits are
    required for all containers. ...'
```

### Exercise 5.2 -- Test with a non-compliant resource (Gatekeeper)

```bash
# Test Gatekeeper policy in the development namespace
kubectl -n development apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: non-compliant-pod
spec:
  containers:
    - name: app
      image: nginx:1.26-alpine
      command: ["sleep", "3600"]
EOF
```

**Expected output:**

```
Error from server (Forbidden): error when creating "STDIN": admission webhook
"validation.gatekeeper.sh" denied the request: [gatekeeper-require-limits] Container <app>
is missing resource limits: {"cpu", "memory"}
[gatekeeper-require-limits] Container <app> is missing resource requests: {"cpu", "memory"}
```

### Exercise 5.3 -- Test with a fully compliant resource

```bash
# Create a ServiceAccount first (for production namespace)
kubectl -n production create serviceaccount app-sa

# Create a fully compliant pod
kubectl -n production apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
spec:
  serviceAccountName: app-sa
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: nginx:1.26-alpine
      command: ["sleep", "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 200m
          memory: 256Mi
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir: {}
EOF
```

**Expected output:**

```
pod/compliant-pod created
```

```bash
# Verify the pod is running
kubectl -n production get pod compliant-pod
```

**Expected output:**

```
NAME            READY   STATUS    RESTARTS   AGE
compliant-pod   1/1     Running   0          10s
```

### Exercise 5.4 -- Test each policy individually

```bash
# Test: Missing resource limits only (other requirements met)
kubectl -n compliance-test apply --dry-run=server -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: test-no-limits
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        readOnlyRootFilesystem: true
EOF
```

```bash
# Test: Missing runAsNonRoot only (other requirements met)
kubectl -n compliance-test apply --dry-run=server -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: test-as-root
spec:
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        readOnlyRootFilesystem: true
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 200m
          memory: 256Mi
EOF
```

```bash
# Test: Default ServiceAccount in production
kubectl -n production apply --dry-run=server -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: test-default-sa
spec:
  serviceAccountName: default
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        readOnlyRootFilesystem: true
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 200m
          memory: 256Mi
EOF
```

**Expected output:**

```
Error from server: error when creating "STDIN": admission webhook "validate.kyverno.svc-fail"
denied the request: ...
kyverno-disallow-default-sa:
  disallow-default-sa: 'validation error: CIS 5.1.5: Using the ''default'' ServiceAccount is
    not allowed in production. ...'
```

### Question 5.1

> Compare the Kyverno and Gatekeeper approaches to policy definition. What are the advantages and disadvantages of YAML-based policies (Kyverno) versus Rego-based policies (Gatekeeper)? In what scenarios would you choose one over the other?

---

## Part 6: Generate Compliance Reports

### Exercise 6.1 -- View Kyverno policy reports

Kyverno automatically generates PolicyReport resources that track compliance status.

```bash
# List policy reports across all namespaces
kubectl get policyreports --all-namespaces
```

**Expected output:**

```
NAMESPACE         NAME                      PASS   FAIL   WARN   ERROR   SKIP   AGE
compliance-test   polr-ns-compliance-test   0      0      0      0       0      5m
development       polr-ns-development       0      0      0      0       0      5m
production        polr-ns-production        4      0      0      0       0      5m
```

```bash
# List cluster-level policy reports
kubectl get clusterpolicyreports
```

```bash
# Get detailed policy report for the production namespace
kubectl -n production get policyreport -o yaml
```

**Expected output (abbreviated):**

```yaml
apiVersion: wgpolicyk8s.io/v1alpha2
kind: PolicyReport
metadata:
  name: polr-ns-production
  namespace: production
results:
  - message: validation rule 'require-cpu-memory-limits' passed.
    policy: kyverno-require-limits
    resources:
      - apiVersion: v1
        kind: Pod
        name: compliant-pod
        namespace: production
    result: pass
    rule: require-cpu-memory-limits
    severity: high
    source: kyverno
    timestamp:
      nanos: 0
      seconds: ...
  - message: validation rule 'require-run-as-non-root' passed.
    policy: kyverno-disallow-root
    ...
summary:
  error: 0
  fail: 0
  pass: 4
  skip: 0
  warn: 0
```

### Exercise 6.2 -- Generate a compliance summary report

```bash
# Create a script to generate a formatted compliance report
cat <<'SCRIPT' > /tmp/compliance-report.sh
#!/bin/bash
# Compliance Report Generator for Kyverno Policy Results

echo "============================================"
echo "  KUBERNETES COMPLIANCE REPORT"
echo "  Generated: $(date '+%Y-%m-%d %H:%M:%S')"
echo "============================================"
echo ""

# Get all policy reports
echo "NAMESPACE-LEVEL COMPLIANCE"
echo "-------------------------------------------"
kubectl get policyreports --all-namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
total_pass = 0
total_fail = 0
total_warn = 0
for report in data.get('items', []):
    ns = report['metadata']['namespace']
    summary = report.get('summary', {})
    p = summary.get('pass', 0)
    f = summary.get('fail', 0)
    w = summary.get('warn', 0)
    total = p + f + w
    score = (p / total * 100) if total > 0 else 100
    status = 'COMPLIANT' if f == 0 else 'NON-COMPLIANT'
    total_pass += p
    total_fail += f
    total_warn += w
    print(f'  {ns:<25} Pass: {p:>3}  Fail: {f:>3}  Warn: {w:>3}  Score: {score:.0f}%  [{status}]')

print()
grand_total = total_pass + total_fail + total_warn
grand_score = (total_pass / grand_total * 100) if grand_total > 0 else 100
print(f'  OVERALL                   Pass: {total_pass:>3}  Fail: {total_fail:>3}  Warn: {total_warn:>3}  Score: {grand_score:.0f}%')
"

echo ""
echo "POLICY STATUS"
echo "-------------------------------------------"
kubectl get clusterpolicies -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
for policy in data.get('items', []):
    name = policy['metadata']['name']
    ready = 'Ready' if policy.get('status', {}).get('ready', False) else 'Not Ready'
    action = policy['spec'].get('validationFailureAction', 'Audit')
    category = policy.get('metadata', {}).get('annotations', {}).get('policies.kyverno.io/category', 'Uncategorized')
    severity = policy.get('metadata', {}).get('annotations', {}).get('policies.kyverno.io/severity', 'unknown')
    rules = len(policy['spec'].get('rules', []))
    print(f'  {name:<40} {action:<10} {severity:<10} {rules} rule(s)  [{ready}]')
"

echo ""
echo "DETAILED FAILURES"
echo "-------------------------------------------"
kubectl get policyreports --all-namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
failures = []
for report in data.get('items', []):
    ns = report['metadata']['namespace']
    for result in report.get('results', []):
        if result.get('result') == 'fail':
            failures.append({
                'namespace': ns,
                'policy': result.get('policy', '?'),
                'rule': result.get('rule', '?'),
                'resource': result.get('resources', [{}])[0].get('name', '?') if result.get('resources') else '?',
                'message': result.get('message', '')[:100]
            })
if failures:
    for f in failures:
        print(f'  [{f[\"namespace\"]}] {f[\"resource\"]} -- Policy: {f[\"policy\"]}')
        print(f'    Rule: {f[\"rule\"]}')
        print(f'    Message: {f[\"message\"]}')
        print()
else:
    print('  No compliance failures detected.')
"

echo ""
echo "GATEKEEPER CONSTRAINT STATUS"
echo "-------------------------------------------"
kubectl get constraints 2>/dev/null || echo "  No Gatekeeper constraints found"

echo ""
echo "============================================"
echo "  REPORT COMPLETE"
echo "============================================"
SCRIPT

chmod +x /tmp/compliance-report.sh
```

```bash
# Run the compliance report
bash /tmp/compliance-report.sh
```

**Expected output:**

```
============================================
  KUBERNETES COMPLIANCE REPORT
  Generated: 2024-01-15 11:00:00
============================================

NAMESPACE-LEVEL COMPLIANCE
-------------------------------------------
  compliance-test             Pass:   0  Fail:   0  Warn:   0  Score: 100%  [COMPLIANT]
  development                 Pass:   0  Fail:   0  Warn:   0  Score: 100%  [COMPLIANT]
  production                  Pass:   4  Fail:   0  Warn:   0  Score: 100%  [COMPLIANT]

  OVERALL                     Pass:   4  Fail:   0  Warn:   0  Score: 100%

POLICY STATUS
-------------------------------------------
  kyverno-disallow-default-sa              Enforce    medium     1 rule(s)  [Ready]
  kyverno-disallow-root                    Enforce    high       1 rule(s)  [Ready]
  kyverno-readonly-rootfs                  Enforce    medium     1 rule(s)  [Ready]
  kyverno-require-limits                   Enforce    high       1 rule(s)  [Ready]

DETAILED FAILURES
-------------------------------------------
  No compliance failures detected.

GATEKEEPER CONSTRAINT STATUS
-------------------------------------------
NAME                        ENFORCEMENT-ACTION   TOTAL-VIOLATIONS
gatekeeper-require-limits   deny                 0

============================================
  REPORT COMPLETE
============================================
```

### Exercise 6.3 -- Create a non-compliant workload and check the report

```bash
# Create a non-compliant deployment in development namespace (only Gatekeeper enforces there)
kubectl -n compliance-test apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: bad-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        readOnlyRootFilesystem: true
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 200m
          memory: 256Mi
EOF
```

> This pod will be admitted because it satisfies the enforced Kyverno policies in the compliance-test namespace (runAsNonRoot, readOnlyRootFilesystem, resource limits are all set). Now let us switch policies to Audit mode to see how violations would appear in reports.

```bash
# Create an Audit-mode policy to detect pods without security best practices
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: kyverno-audit-best-practices
  annotations:
    policies.kyverno.io/title: Audit Security Best Practices
    policies.kyverno.io/category: Best Practices
    policies.kyverno.io/severity: low
spec:
  validationFailureAction: Audit
  background: true
  rules:
    - name: check-automount-sa-token
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - compliance-test
                - production
                - development
      validate:
        message: "Best practice: Set automountServiceAccountToken to false when SA token is not needed."
        pattern:
          spec:
            automountServiceAccountToken: false
    - name: check-seccomp-profile
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - compliance-test
                - production
                - development
      validate:
        message: "Best practice: Set seccompProfile.type to RuntimeDefault or Localhost."
        pattern:
          spec:
            securityContext:
              seccompProfile:
                type: "RuntimeDefault | Localhost"
EOF
```

```bash
# Wait for background scanning to complete (check every 10 seconds)
sleep 15

# Re-run the compliance report
bash /tmp/compliance-report.sh
```

Now the report should show audit warnings for pods missing `automountServiceAccountToken: false` and `seccompProfile`.

### Question 6.1

> What is the difference between Enforce and Audit validation failure actions in Kyverno? How would you use Audit mode during a policy rollout? Describe a strategy for rolling out a new policy in production without causing downtime.

---

## Challenge Exercise

### Implement a Complete Policy Suite for PCI DSS Relevant Controls

PCI DSS (Payment Card Industry Data Security Standard) has several requirements that map to Kubernetes security controls. Implement policies that enforce the following PCI DSS relevant controls:

| PCI DSS Requirement | Description | Kubernetes Control |
|---------------------|-------------|-------------------|
| 1.3 | Restrict inbound/outbound traffic | NetworkPolicy default deny |
| 2.1 | Change vendor-supplied defaults | Non-default ServiceAccount |
| 2.2.4 | Configure system security parameters | Pod Security Standards (restricted) |
| 6.3.1 | Identify and manage security vulnerabilities | Image scanning (labels/annotations) |
| 7.1 | Limit access to system components | RBAC least privilege |
| 8.1 | Identify and authenticate users | Disable automountServiceAccountToken |
| 10.1 | Implement audit trails | Require audit labels |

Tasks:

1. Create Kyverno policies for each PCI DSS requirement listed above.
2. Test each policy with both compliant and non-compliant resources.
3. Generate a compliance report showing the status of all PCI DSS controls.
4. Document any gaps that cannot be addressed through admission policies alone.

<details>
<summary>Hint</summary>

For requirement 1.3 (NetworkPolicy), use a Kyverno `generate` rule to automatically create a default-deny NetworkPolicy when a namespace is created.

For requirement 6.3.1 (vulnerability scanning), use a validation rule that checks for an annotation like `security.example.com/scan-result: pass` on pods, which would be applied by your CI/CD pipeline after image scanning.

For requirement 10.1 (audit trails), require labels like `compliance.example.com/pci-scope: "true"` on all pods in PCI-scoped namespaces.
</details>

<details>
<summary>Solution</summary>

```bash
# Create a PCI-scoped namespace
kubectl create namespace pci-workloads
kubectl label namespace pci-workloads compliance.example.com/pci-scope="true"

# Create a ServiceAccount for PCI workloads
kubectl -n pci-workloads create serviceaccount pci-app-sa

# PCI 1.3: Auto-generate default-deny NetworkPolicy
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-1-3-default-deny-netpol
  annotations:
    policies.kyverno.io/title: "PCI 1.3: Default Deny NetworkPolicy"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: critical
spec:
  rules:
    - name: generate-default-deny
      match:
        any:
          - resources:
              kinds:
                - Namespace
              selector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      generate:
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        name: pci-default-deny
        namespace: "{{request.object.metadata.name}}"
        synchronize: true
        data:
          spec:
            podSelector: {}
            policyTypes:
              - Ingress
              - Egress
EOF

# PCI 2.1: Non-default ServiceAccount
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-2-1-no-default-sa
  annotations:
    policies.kyverno.io/title: "PCI 2.1: No Default ServiceAccount"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-non-default-sa
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      validate:
        message: "PCI 2.1: Pods must use a dedicated ServiceAccount, not 'default'."
        pattern:
          spec:
            serviceAccountName: "!default"
EOF

# PCI 2.2.4: Restricted security context
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-2-2-4-restricted-security
  annotations:
    policies.kyverno.io/title: "PCI 2.2.4: Restricted Security Context"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: critical
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-restricted-pod
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      validate:
        message: >-
          PCI 2.2.4: Pods must run with restricted security context
          (runAsNonRoot, drop ALL capabilities, readOnlyRootFilesystem,
          no privilege escalation).
        pattern:
          spec:
            securityContext:
              runAsNonRoot: true
            containers:
              - securityContext:
                  allowPrivilegeEscalation: false
                  readOnlyRootFilesystem: true
                  capabilities:
                    drop:
                      - ALL
EOF

# PCI 6.3.1: Require scan results annotation
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-6-3-1-scan-results
  annotations:
    policies.kyverno.io/title: "PCI 6.3.1: Require Vulnerability Scan"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-scan-annotation
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      validate:
        message: >-
          PCI 6.3.1: Pods must have a vulnerability scan result annotation
          (security.example.com/scan-result: pass). Add this in your CI/CD
          pipeline after scanning the image.
        pattern:
          metadata:
            annotations:
              security.example.com/scan-result: "pass"
EOF

# PCI 8.1: Disable automatic SA token mounting
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-8-1-disable-sa-token
  annotations:
    policies.kyverno.io/title: "PCI 8.1: Disable Auto SA Token"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: medium
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-disabled-automount
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      validate:
        message: "PCI 8.1: automountServiceAccountToken must be set to false."
        pattern:
          spec:
            automountServiceAccountToken: false
EOF

# PCI 10.1: Require audit labels
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-10-1-audit-labels
  annotations:
    policies.kyverno.io/title: "PCI 10.1: Require Audit Labels"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: medium
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-audit-labels
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      validate:
        message: "PCI 10.1: Pods must have audit labels (app, team, data-classification)."
        pattern:
          metadata:
            labels:
              app: "?*"
              team: "?*"
              data-classification: "?*"
EOF

# PCI 7.1: Require resource limits (least-privilege resource allocation)
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pci-7-1-resource-limits
  annotations:
    policies.kyverno.io/title: "PCI 7.1: Require Resource Limits"
    policies.kyverno.io/category: PCI DSS
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-resource-limits
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  compliance.example.com/pci-scope: "true"
      validate:
        message: "PCI 7.1: CPU and memory limits are required."
        pattern:
          spec:
            containers:
              - resources:
                  limits:
                    cpu: "?*"
                    memory: "?*"
                  requests:
                    cpu: "?*"
                    memory: "?*"
EOF

# Verify all PCI policies are ready
echo "=== PCI DSS Policies ==="
kubectl get clusterpolicies -l 'policies.kyverno.io/category=PCI DSS' 2>/dev/null || \
kubectl get clusterpolicies | grep pci

# Test: Deploy a fully PCI-compliant pod
kubectl -n pci-workloads apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: pci-compliant-app
  labels:
    app: payment-processor
    team: payments
    data-classification: confidential
  annotations:
    security.example.com/scan-result: "pass"
spec:
  serviceAccountName: pci-app-sa
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: nginx:1.26-alpine
      command: ["sleep", "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 200m
          memory: 256Mi
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir: {}
EOF

echo ""
echo "=== PCI-Compliant Pod Status ==="
kubectl -n pci-workloads get pod pci-compliant-app

# Test: Try deploying a non-compliant pod (should fail)
echo ""
echo "=== Testing Non-Compliant Pod (should fail) ==="
kubectl -n pci-workloads run bad-pod --image=nginx:1.26-alpine 2>&1

# Verify the auto-generated NetworkPolicy
echo ""
echo "=== Auto-Generated NetworkPolicy ==="
kubectl -n pci-workloads get networkpolicies

# Generate the final PCI compliance report
echo ""
sleep 10  # Wait for background scan
bash /tmp/compliance-report.sh
```

**Expected output:**

```
=== PCI DSS Policies ===
NAME                            ADMISSION   BACKGROUND   VALIDATE ACTION   READY
pci-1-3-default-deny-netpol     true        true         Audit             True
pci-2-1-no-default-sa           true        true         Enforce           True
pci-2-2-4-restricted-security   true        true         Enforce           True
pci-6-3-1-scan-results          true        true         Enforce           True
pci-7-1-resource-limits         true        true         Enforce           True
pci-8-1-disable-sa-token        true        true         Enforce           True
pci-10-1-audit-labels           true        true         Enforce           True

=== PCI-Compliant Pod Status ===
NAME                READY   STATUS    RESTARTS   AGE
pci-compliant-app   1/1     Running   0          10s

=== Testing Non-Compliant Pod (should fail) ===
Error from server: ...

=== Auto-Generated NetworkPolicy ===
NAME               POD-SELECTOR   AGE
pci-default-deny   <none>         30s
```

**Gaps documentation:**

| PCI Requirement | Covered by Policy | Gaps |
|----------------|-------------------|------|
| 1.3 Traffic restriction | Yes (NetworkPolicy generated) | Specific allow rules must be added per service |
| 2.1 Change defaults | Yes (non-default SA) | Does not enforce password changes on databases |
| 2.2.4 Security params | Yes (restricted context) | Does not cover all OS-level hardening |
| 6.3.1 Vuln scanning | Partial (annotation check) | Actual scanning is done in CI/CD, not in admission |
| 7.1 Least privilege | Partial (resource limits) | RBAC review requires separate tooling |
| 8.1 Authenticate users | Yes (disable SA token) | User authentication is handled by the API server |
| 10.1 Audit trails | Partial (labels) | API server audit logging configured separately |

</details>

---

## Cleanup

```bash
# Delete all Kyverno policies
kubectl delete clusterpolicies --all

# Delete the kind cluster
kind delete cluster --name policy-lab

# Clean up temporary files
rm -f /tmp/compliance-report.sh
```

**Expected output:**

```
Deleting cluster "policy-lab" ...
Deleted nodes: ["policy-lab-control-plane" "policy-lab-worker"]
```

---

## Summary

In this lab you learned how to:

- **Install Kyverno and OPA Gatekeeper** as policy engines, understanding their different approaches to policy definition (YAML vs. Rego)
- **Create compliance-mapped policies** for CIS and PCI DSS requirements, including resource limits, non-root execution, ServiceAccount restrictions, and read-only filesystems
- **Test policy enforcement** using both compliant and non-compliant resources, demonstrating that Enforce mode blocks violations while Audit mode reports them
- **Generate compliance reports** from Kyverno PolicyReport resources, providing visibility into the compliance status of workloads across namespaces

Key takeaways for the KCSA exam:

- **Policy as Code** treats security policies like software -- they are version-controlled, tested, and deployed through automation
- **Kyverno** uses Kubernetes-native YAML and supports validate, mutate, generate, and verifyImages rules
- **OPA Gatekeeper** uses the Rego language for more complex policy logic, with ConstraintTemplates defining reusable policy patterns and Constraints applying them
- **Compliance mapping** connects Kubernetes security controls to regulatory frameworks (CIS, PCI DSS, NIST, SOC 2), making it possible to demonstrate compliance through policy enforcement
- **Audit mode** should always precede Enforce mode when rolling out new policies, to assess impact before blocking workloads
- **PolicyReports** (a Kubernetes standard) provide a uniform way to view compliance status regardless of the policy engine used
