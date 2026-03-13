# Lab 5.1: Admission Control in Kubernetes

## Objectives

By the end of this lab you will be able to:

- Explain the role of admission controllers in the Kubernetes API request lifecycle
- Explore built-in admission controllers and understand which are enabled by default
- Install Kyverno as a dynamic admission controller
- Create and test policies that enforce security requirements
- Build a comprehensive admission policy set for production workloads

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- `helm` CLI installed (v3.12+)
- Familiarity with Kubernetes Deployments and Pods

## Estimated Time

**45 minutes**

---

## Part 1: Set Up the Lab Environment

### Step 1 -- Create a kind cluster

```bash
cat <<'EOF' > /tmp/admission-cluster.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: admission-lab
nodes:
  - role: control-plane
  - role: worker
EOF

kind create cluster --config /tmp/admission-cluster.yaml
```

**Expected output:**

```
Creating cluster "admission-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-admission-lab"
```

### Step 2 -- Create test namespaces

```bash
kubectl create namespace policy-test
kubectl create namespace production
```

---

## Part 2: Explore Built-in Admission Controllers

Admission controllers intercept requests to the Kubernetes API server after authentication and authorization, but before the object is persisted to etcd. They can validate or mutate (modify) the request.

### Exercise 2.1 -- Identify enabled admission controllers

```bash
# Check which admission controllers are enabled on the API server
kubectl get pods -n kube-system kube-apiserver-admission-lab-control-plane \
  -o jsonpath='{.spec.containers[0].command}' | tr ',' '\n' | grep -i admission
```

**Expected output:**

```
--enable-admission-plugins=NodeRestriction
```

> Note: In Kubernetes v1.30, many admission controllers are enabled by default even when not listed explicitly. The explicitly listed ones are *additional* controllers.

### Exercise 2.2 -- List the default admission controllers

The following admission controllers are enabled by default in Kubernetes v1.30:

```bash
# Query the API server for the full list via the verbose flag
# First, let's check what happens when we interact with the admission chain
kubectl create namespace admission-test --dry-run=server -o yaml 2>&1 | head -20
```

```bash
# View the compiled-in defaults by checking the API server binary
# In a kind cluster, we can look at the API server pod's help
kubectl -n kube-system exec kube-apiserver-admission-lab-control-plane -- \
  kube-apiserver --help 2>&1 | grep -A 5 "enable-admission-plugins" | head -10
```

Key built-in admission controllers in Kubernetes v1.30:

| Controller | Type | Purpose |
|------------|------|---------|
| `NamespaceLifecycle` | Validating | Prevents operations in non-existent or terminating namespaces |
| `LimitRanger` | Mutating + Validating | Enforces resource limits defined by LimitRange objects |
| `ServiceAccount` | Mutating | Automatically assigns default service account and mounts tokens |
| `PodSecurity` | Validating | Enforces Pod Security Standards at the namespace level |
| `NodeRestriction` | Validating | Limits what a kubelet can modify (only its own node and pods) |
| `ResourceQuota` | Validating | Enforces resource quotas defined by ResourceQuota objects |
| `DefaultStorageClass` | Mutating | Assigns default StorageClass to PVCs without one |
| `MutatingAdmissionWebhook` | Mutating | Calls external mutating webhooks |
| `ValidatingAdmissionWebhook` | Validating | Calls external validating webhooks |

### Exercise 2.3 -- Observe LimitRanger in action

```bash
# Create a LimitRange in the policy-test namespace
kubectl -n policy-test apply -f - <<'EOF'
apiVersion: v1
kind: LimitRange
metadata:
  name: default-limits
spec:
  limits:
    - default:
        cpu: "200m"
        memory: "256Mi"
      defaultRequest:
        cpu: "100m"
        memory: "128Mi"
      max:
        cpu: "1"
        memory: "1Gi"
      min:
        cpu: "50m"
        memory: "64Mi"
      type: Container
EOF
```

```bash
# Create a pod WITHOUT resource specifications
kubectl -n policy-test run limit-test --image=busybox:1.36 --command -- sleep 3600

# Check what resources were assigned by the LimitRanger admission controller
kubectl -n policy-test get pod limit-test -o jsonpath='{.spec.containers[0].resources}' | python3 -m json.tool
```

**Expected output:**

```json
{
    "limits": {
        "cpu": "200m",
        "memory": "256Mi"
    },
    "requests": {
        "cpu": "100m",
        "memory": "128Mi"
    }
}
```

> The LimitRanger admission controller automatically injected the default resource requests and limits. This is an example of a **mutating** admission controller.

```bash
# Try to create a pod that exceeds the maximum limits -- this should be REJECTED
kubectl -n policy-test run overlimit-test --image=busybox:1.36 \
  --overrides='{"spec":{"containers":[{"name":"overlimit-test","image":"busybox:1.36","command":["sleep","3600"],"resources":{"requests":{"cpu":"2","memory":"2Gi"}}}]}}' 2>&1
```

**Expected output:**

```
Error from server (Forbidden): pods "overlimit-test" is forbidden: [maximum cpu usage per
Container is 1, but limit is 2, maximum memory usage per Container is 1Gi, but limit is 2Gi]
```

### Question 2.1

> What is the difference between a mutating admission controller and a validating admission controller? In what order are they called during the API request lifecycle? Why does the order matter?

---

## Part 3: Install Kyverno

Kyverno is a policy engine designed specifically for Kubernetes. It uses Kubernetes-native YAML to define policies, making it easier to adopt than OPA/Gatekeeper which requires learning Rego.

### Exercise 3.1 -- Install Kyverno using Helm

```bash
# Add the Kyverno Helm repository
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
```

**Expected output:**

```
"kyverno" has been added to your repositories
Hang tight while we grab the latest from your chart repositories...
...Successfully got an update from the "kyverno" chart repository
Update Complete. ⎈Happy Helming!⎈
```

```bash
# Install Kyverno
helm install kyverno kyverno/kyverno \
  --namespace kyverno \
  --create-namespace \
  --set admissionController.replicas=1 \
  --set backgroundController.replicas=1 \
  --set cleanupController.replicas=1 \
  --set reportsController.replicas=1
```

**Expected output:**

```
NAME: kyverno
LAST DEPLOYED: ...
NAMESPACE: kyverno
STATUS: deployed
REVISION: 1
...
```

### Exercise 3.2 -- Verify Kyverno is running

```bash
# Check Kyverno pods
kubectl -n kyverno get pods
```

**Expected output:**

```
NAME                                             READY   STATUS    RESTARTS   AGE
kyverno-admission-controller-xxxxx-yyyyy         1/1     Running   0          60s
kyverno-background-controller-xxxxx-yyyyy        1/1     Running   0          60s
kyverno-cleanup-controller-xxxxx-yyyyy           1/1     Running   0          60s
kyverno-reports-controller-xxxxx-yyyyy           1/1     Running   0          60s
```

```bash
# Check that the ValidatingWebhookConfiguration was created
kubectl get validatingwebhookconfigurations | grep kyverno
```

**Expected output:**

```
kyverno-cleanup-validating-webhook-cfg   1          90s
kyverno-policy-validating-webhook-cfg    1          90s
kyverno-resource-validating-webhook-cfg  0          90s
```

```bash
# Check that the MutatingWebhookConfiguration was created
kubectl get mutatingwebhookconfigurations | grep kyverno
```

**Expected output:**

```
kyverno-policy-mutating-webhook-cfg     1          90s
kyverno-resource-mutating-webhook-cfg   0          90s
kyverno-verify-mutating-webhook-cfg     1          90s
```

---

## Part 4: Create and Test Policies

### Exercise 4.1 -- Policy: Require labels on all resources

```bash
# Create a policy that requires specific labels on all pods
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-labels
  annotations:
    policies.kyverno.io/title: Require Labels
    policies.kyverno.io/description: >-
      Requires that all pods have 'app' and 'team' labels.
      This ensures proper resource ownership and monitoring.
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-app-label
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "The label 'app' is required on all pods."
        pattern:
          metadata:
            labels:
              app: "?*"
    - name: require-team-label
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "The label 'team' is required on all pods."
        pattern:
          metadata:
            labels:
              team: "?*"
EOF
```

```bash
# Verify the policy was created
kubectl get clusterpolicy require-labels
```

**Expected output:**

```
NAME             ADMISSION   BACKGROUND   VALIDATE ACTION   READY   AGE   MESSAGE
require-labels   true        true         Enforce           True    10s   Ready
```

```bash
# Test: Create a pod WITHOUT the required labels -- should FAIL
kubectl -n policy-test run no-labels --image=busybox:1.36 --command -- sleep 3600 2>&1
```

**Expected output:**

```
Error from server: admission webhook "validate.kyverno.svc-fail" denied the request:

resource Pod/policy-test/no-labels was blocked due to the following policies

require-labels:
  require-app-label: 'validation error: The label ''app'' is required on all pods.
    rule require-app-label failed at path /metadata/labels/app/'
  require-team-label: 'validation error: The label ''team'' is required on all pods.
    rule require-team-label failed at path /metadata/labels/team/'
```

```bash
# Test: Create a pod WITH the required labels -- should SUCCEED
kubectl -n policy-test run with-labels \
  --image=busybox:1.36 \
  --labels="app=myapp,team=platform" \
  --command -- sleep 3600

kubectl -n policy-test get pod with-labels --show-labels
```

**Expected output:**

```
NAME          READY   STATUS    RESTARTS   AGE   LABELS
with-labels   1/1     Running   0          10s   app=myapp,team=platform
```

### Exercise 4.2 -- Policy: Block the latest tag

```bash
# Create a policy that blocks images using the :latest tag
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-latest-tag
  annotations:
    policies.kyverno.io/title: Disallow Latest Tag
    policies.kyverno.io/description: >-
      Requires that all container images specify an explicit tag
      and do not use ':latest'. Using latest makes deployments
      non-deterministic and prevents rollback.
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-image-tag
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "An image tag is required. Using ':latest' or no tag is not allowed."
        pattern:
          spec:
            containers:
              - image: "*:*"
    - name: validate-image-tag
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "The ':latest' tag is not allowed. Use a specific version tag."
        pattern:
          spec:
            containers:
              - image: "!*:latest"
EOF
```

```bash
# Verify the policy
kubectl get clusterpolicy disallow-latest-tag
```

**Expected output:**

```
NAME                   ADMISSION   BACKGROUND   VALIDATE ACTION   READY   AGE   MESSAGE
disallow-latest-tag    true        true         Enforce           True    10s   Ready
```

```bash
# Test: Create a pod with :latest tag -- should FAIL
kubectl -n policy-test run latest-test \
  --image=nginx:latest \
  --labels="app=test,team=platform" \
  --command -- sleep 3600 2>&1
```

**Expected output:**

```
Error from server: admission webhook "validate.kyverno.svc-fail" denied the request:

resource Pod/policy-test/latest-test was blocked due to the following policies

disallow-latest-tag:
  validate-image-tag: 'validation error: The '':latest'' tag is not allowed. Use a specific
    version tag. rule validate-image-tag failed at path /spec/containers/0/image/'
```

```bash
# Test: Create a pod with no tag (defaults to :latest) -- should FAIL
kubectl -n policy-test run notag-test \
  --image=nginx \
  --labels="app=test,team=platform" \
  --command -- sleep 3600 2>&1
```

**Expected output:**

```
Error from server: admission webhook "validate.kyverno.svc-fail" denied the request:

resource Pod/policy-test/notag-test was blocked due to the following policies

disallow-latest-tag:
  require-image-tag: 'validation error: An image tag is required. Using '':latest'' or no
    tag is not allowed. rule require-image-tag failed at path /spec/containers/0/image/'
```

```bash
# Test: Create a pod with a specific tag -- should SUCCEED
kubectl -n policy-test run tagged-test \
  --image=nginx:1.26-alpine \
  --labels="app=test,team=platform" \
  --command -- sleep 3600

kubectl -n policy-test get pod tagged-test
```

**Expected output:**

```
NAME          READY   STATUS    RESTARTS   AGE
tagged-test   1/1     Running   0          10s
```

### Exercise 4.3 -- Policy: Enforce resource limits

```bash
# Create a policy that requires resource limits on all containers
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-resource-limits
  annotations:
    policies.kyverno.io/title: Require Resource Limits
    policies.kyverno.io/description: >-
      Requires that all containers specify CPU and memory limits.
      This prevents resource exhaustion and ensures fair scheduling.
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-limits
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "CPU and memory limits are required for all containers."
        pattern:
          spec:
            containers:
              - resources:
                  limits:
                    memory: "?*"
                    cpu: "?*"
    - name: require-requests
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "CPU and memory requests are required for all containers."
        pattern:
          spec:
            containers:
              - resources:
                  requests:
                    memory: "?*"
                    cpu: "?*"
EOF
```

```bash
# Test: Create a pod WITHOUT resource limits -- should FAIL
# (Note: the LimitRange from Part 2 will add defaults, so we test in a different namespace)
kubectl -n production run no-limits \
  --image=nginx:1.26-alpine \
  --labels="app=test,team=platform" \
  --command -- sleep 3600 2>&1
```

**Expected output:**

```
Error from server: admission webhook "validate.kyverno.svc-fail" denied the request:

resource Pod/production/no-limits was blocked due to the following policies

require-resource-limits:
  require-limits: 'validation error: CPU and memory limits are required for all containers.
    rule require-limits failed at path /spec/containers/0/resources/limits/memory/'
  require-requests: 'validation error: CPU and memory requests are required for all containers.
    rule require-requests failed at path /spec/containers/0/resources/requests/memory/'
```

```bash
# Test: Create a pod WITH resource limits -- should SUCCEED
kubectl -n production apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: with-limits
  labels:
    app: test
    team: platform
spec:
  containers:
    - name: nginx
      image: nginx:1.26-alpine
      command: ["sleep", "3600"]
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 200m
          memory: 256Mi
EOF

kubectl -n production get pod with-limits
```

**Expected output:**

```
NAME          READY   STATUS    RESTARTS   AGE
with-limits   1/1     Running   0          10s
```

### Exercise 4.4 -- Verify all policies are active

```bash
# List all cluster policies
kubectl get clusterpolicies
```

**Expected output:**

```
NAME                      ADMISSION   BACKGROUND   VALIDATE ACTION   READY   AGE     MESSAGE
disallow-latest-tag       true        true         Enforce           True    5m      Ready
require-labels            true        true         Enforce           True    8m      Ready
require-resource-limits   true        true         Enforce           True    2m      Ready
```

```bash
# Check policy reports for existing violations
kubectl get policyreports --all-namespaces
```

### Question 4.1

> Explain the difference between `validationFailureAction: Enforce` and `validationFailureAction: Audit`. When would you use each mode? How does this relate to a safe rollout strategy for new policies?

---

## Challenge Exercise

### Create a Comprehensive Admission Policy Set

Design and implement a production-grade admission policy set that covers the following security requirements:

1. **Image registry restriction** -- Only allow images from trusted registries (e.g., `docker.io/library/`, `ghcr.io/your-org/`)
2. **Disallow privileged containers** -- Block any pod with `privileged: true`
3. **Require non-root execution** -- Enforce `runAsNonRoot: true`
4. **Require read-only root filesystem** -- Enforce `readOnlyRootFilesystem: true`
5. **Disallow host namespaces** -- Block `hostPID`, `hostNetwork`, `hostIPC`
6. **Require probes** -- Enforce liveness and readiness probes on all containers
7. **Mutating policy: Add default security context** -- Automatically add security context if missing
8. **Generate policy: Create default NetworkPolicy** -- Automatically create a default-deny NetworkPolicy when a new namespace is created

Test each policy with both compliant and non-compliant resources.

<details>
<summary>Hint</summary>

Kyverno supports three policy types:

- **Validate** -- reject non-compliant resources
- **Mutate** -- modify resources to add defaults
- **Generate** -- create new resources automatically

For the mutating policy, use the `mutate` clause:

```yaml
spec:
  rules:
    - name: add-security-context
      match: ...
      mutate:
        patchStrategicMerge:
          spec:
            containers:
              - (name): "*"
                securityContext:
                  runAsNonRoot: true
                  allowPrivilegeEscalation: false
```

For the generate policy, use the `generate` clause to create a NetworkPolicy when a Namespace is created.
</details>

<details>
<summary>Solution</summary>

```bash
# Policy 1: Restrict image registries
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: validate-registries
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: >-
          Images must be from trusted registries: docker.io/library/, ghcr.io/, or
          registry.k8s.io/. Found image: {{request.object.spec.containers[*].image}}
        pattern:
          spec:
            containers:
              - image: "docker.io/library/* | ghcr.io/* | registry.k8s.io/* | nginx:* | busybox:* | bitnami/*"
EOF

# Policy 2: Disallow privileged containers
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: deny-privileged
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "Privileged containers are not allowed."
        pattern:
          spec:
            containers:
              - securityContext:
                  privileged: "false"
EOF

# Policy 3: Require non-root execution
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-run-as-non-root
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: check-run-as-non-root
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - production
      validate:
        message: "Pods must set runAsNonRoot to true."
        anyPattern:
          - spec:
              securityContext:
                runAsNonRoot: true
          - spec:
              containers:
                - securityContext:
                    runAsNonRoot: true
EOF

# Policy 4: Disallow host namespaces
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-host-namespaces
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: deny-host-pid
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "hostPID is not allowed."
        pattern:
          spec:
            =(hostPID): "false"
    - name: deny-host-network
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "hostNetwork is not allowed."
        pattern:
          spec:
            =(hostNetwork): "false"
    - name: deny-host-ipc
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      validate:
        message: "hostIPC is not allowed."
        pattern:
          spec:
            =(hostIPC): "false"
EOF

# Policy 5: Mutating policy -- add default security context
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: add-default-security-context
spec:
  background: false
  rules:
    - name: add-security-context
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - policy-test
                - production
      mutate:
        patchStrategicMerge:
          spec:
            securityContext:
              +(seccompProfile):
                type: RuntimeDefault
            containers:
              - (name): "*"
                securityContext:
                  +(allowPrivilegeEscalation): false
                  +(capabilities):
                    drop:
                      - ALL
EOF

# Policy 6: Generate default-deny NetworkPolicy for new namespaces
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: generate-default-deny-netpol
spec:
  rules:
    - name: generate-default-deny
      match:
        any:
          - resources:
              kinds:
                - Namespace
      exclude:
        any:
          - resources:
              namespaces:
                - kube-system
                - kube-public
                - kube-node-lease
                - kyverno
      generate:
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        name: default-deny-all
        namespace: "{{request.object.metadata.name}}"
        synchronize: true
        data:
          spec:
            podSelector: {}
            policyTypes:
              - Ingress
              - Egress
EOF

# Verify all policies
kubectl get clusterpolicies

# Test the generate policy by creating a new namespace
kubectl create namespace auto-secured

# Check that a NetworkPolicy was automatically created
kubectl -n auto-secured get networkpolicies
```

**Expected output for the NetworkPolicy check:**

```
NAME               POD-SELECTOR   AGE
default-deny-all   <none>         5s
```

**Test a fully compliant pod:**

```bash
kubectl -n production apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
  labels:
    app: compliant-test
    team: platform
spec:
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
        privileged: false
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

```bash
# Verify the mutating policy added defaults
kubectl -n production get pod compliant-pod -o jsonpath='{.spec.securityContext.seccompProfile}' | python3 -m json.tool
```

**Expected output:**

```json
{
    "type": "RuntimeDefault"
}
```

</details>

---

## Cleanup

```bash
# Delete all Kyverno policies
kubectl delete clusterpolicies --all

# Delete the kind cluster
kind delete cluster --name admission-lab
```

**Expected output:**

```
Deleting cluster "admission-lab" ...
Deleted nodes: ["admission-lab-control-plane" "admission-lab-worker"]
```

---

## Summary

In this lab you learned how to:

- **Explore built-in admission controllers** such as LimitRanger, PodSecurity, and NodeRestriction, understanding how they mutate and validate API requests
- **Install Kyverno** as a dynamic admission controller using Helm, with both ValidatingWebhookConfiguration and MutatingWebhookConfiguration
- **Create validation policies** to enforce security requirements: required labels, blocking the latest tag, and enforcing resource limits
- **Test policy enforcement** with both compliant and non-compliant resources, verifying that policies correctly accept or reject requests

Key takeaways for the KCSA exam:

- **Admission controllers** are the last line of defense before a resource is persisted to etcd
- **Mutating controllers** run before **validating controllers**, and external webhooks are called at the end of each phase
- **Kyverno** provides Kubernetes-native policy management using standard YAML, supporting validate, mutate, generate, and verify image rules
- **Enforcement vs. Audit mode** -- always start with Audit to assess impact before switching to Enforce
- **Defense in depth** -- combine admission policies with Pod Security Standards, RBAC, and NetworkPolicies for comprehensive security
