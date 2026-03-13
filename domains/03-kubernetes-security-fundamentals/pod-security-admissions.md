# Pod Security Admissions

## Overview

The **Pod Security Admission (PSA)** controller is the built-in Kubernetes admission controller that enforces Pod Security Standards at the namespace level. It replaced the deprecated PodSecurityPolicy (removed in v1.25) and is enabled by default since Kubernetes v1.23. PSA operates through namespace labels that specify which Pod Security Standard level to enforce and in which mode (enforce, audit, or warn).

## Key Topics

### Pod Security Admission Controller

The PSA controller is a **built-in validating admission controller** that intercepts pod creation and update requests. It evaluates pods against Pod Security Standards configured on the namespace where the pod is being created.

**Key characteristics:**

- **Built-in** -- no separate installation required; part of the kube-apiserver
- **Namespace-scoped** -- configured via labels on individual namespaces
- **Non-mutating** -- it only validates; it does not modify pod specs to make them compliant
- **Evaluates at pod level** -- checks the pod template in Deployments, StatefulSets, Jobs, etc.

### The Three Modes

PSA supports three modes that can be used independently or together on any namespace:

| Mode | Behavior | Label |
|------|----------|-------|
| **enforce** | Rejects pods that violate the policy. Pods that do not comply will **not be created**. | `pod-security.kubernetes.io/enforce` |
| **audit** | Records violations in the **audit log** but allows the pod to be created. | `pod-security.kubernetes.io/audit` |
| **warn** | Sends a **warning** to the API client (visible in kubectl output) but allows the pod to be created. | `pod-security.kubernetes.io/warn` |

Each mode is set independently, and you can combine them. A common pattern is to set `enforce` at one level and `warn`/`audit` at a stricter level.

```yaml
# Namespace with all three modes configured
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    # Enforce baseline -- reject pods that violate baseline
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/enforce-version: v1.30
    # Warn on restricted -- show warnings for restricted violations
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30
    # Audit restricted -- log restricted violations in audit log
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.30
```

### Namespace Label Format

The labels follow a strict naming convention:

```
pod-security.kubernetes.io/<MODE>: <LEVEL>
pod-security.kubernetes.io/<MODE>-version: <VERSION>
```

Where:

- `<MODE>` is one of: `enforce`, `audit`, `warn`
- `<LEVEL>` is one of: `privileged`, `baseline`, `restricted`
- `<VERSION>` is a Kubernetes minor version (e.g., `v1.30`) or `latest`

**Version pinning** is important: it ensures the policy evaluation uses the PSS definitions from a specific Kubernetes version, preventing unexpected behavior during cluster upgrades.

```bash
# Label a namespace to enforce the restricted level
kubectl label namespace secure-apps \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.30

# Label a namespace with warn mode for restricted
kubectl label namespace staging \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/warn-version=v1.30

# Remove PSA labels from a namespace
kubectl label namespace legacy \
  pod-security.kubernetes.io/enforce-

# View current labels on a namespace
kubectl get namespace production --show-labels
```

### Configuring PSA Per Namespace

Different namespaces typically need different security postures:

```yaml
# kube-system -- privileged (system workloads need full access)
apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
  labels:
    pod-security.kubernetes.io/enforce: privileged

---
# development -- baseline enforced, restricted warnings
apiVersion: v1
kind: Namespace
metadata:
  name: development
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30

---
# production -- restricted enforced
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.30
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30
```

### PSA Admission Configuration (Cluster-Level Defaults)

You can set cluster-wide defaults using an **AdmissionConfiguration** file passed to the kube-apiserver:

```yaml
# /etc/kubernetes/psa/admission-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: PodSecurity
    configuration:
      apiVersion: pod-security.admission.config.k8s.io/v1
      kind: PodSecurityConfiguration
      # Cluster-wide defaults applied to all namespaces
      defaults:
        enforce: "baseline"
        enforce-version: "v1.30"
        audit: "restricted"
        audit-version: "v1.30"
        warn: "restricted"
        warn-version: "v1.30"
      # Exemptions from enforcement
      exemptions:
        # Exempt specific usernames
        usernames:
          - "system:serviceaccount:kube-system:replicaset-controller"
        # Exempt specific runtime class names
        runtimeClasses:
          - "kata-containers"
        # Exempt specific namespaces
        namespaces:
          - "kube-system"
          - "kube-public"
          - "istio-system"
```

The kube-apiserver must be started with the admission configuration file:

```bash
# In the kube-apiserver manifest or command line:
kube-apiserver \
  --admission-control-config-file=/etc/kubernetes/psa/admission-config.yaml \
  # ... other flags
```

### Exemptions

Exemptions allow specific users, RuntimeClasses, or namespaces to bypass PSA enforcement. They are configured only at the cluster level (in the AdmissionConfiguration), not per namespace.

**Three exemption dimensions:**

| Exemption Type | Description | Example |
|---------------|-------------|---------|
| **Usernames** | Exempt specific authenticated users or service accounts | `system:serviceaccount:kube-system:*` |
| **RuntimeClasses** | Exempt pods using specific RuntimeClass names | `kata-containers`, `gvisor` |
| **Namespaces** | Exempt entire namespaces from cluster-wide defaults | `kube-system`, `kube-public` |

**Important:** Namespace-level labels always override cluster-wide defaults. Exemptions only apply to the defaults, not to namespace-level labels.

### Migration from PodSecurityPolicy (PSP) to PSA

PodSecurityPolicy was removed in Kubernetes v1.25. The recommended migration path:

1. **Inventory existing PSPs** -- understand what each PSP allows and denies

```bash
# List all PodSecurityPolicies (pre-v1.25 clusters)
kubectl get psp

# Describe a specific PSP to see its rules
kubectl describe psp restricted-psp
```

1. **Map PSP rules to PSS levels** -- determine which PSS level matches each PSP

| PSP Setting | PSS Level Equivalent |
|------------|---------------------|
| `privileged: true` | Privileged |
| `hostNetwork: false`, `privileged: false` | Baseline |
| `runAsUser: MustRunAsNonRoot`, `allowPrivilegeEscalation: false` | Restricted |

1. **Apply PSA labels in warn/audit mode first**

```bash
# Apply warn and audit labels to test impact
kubectl label namespace my-app \
  pod-security.kubernetes.io/warn=baseline \
  pod-security.kubernetes.io/audit=baseline
```

1. **Review warnings and audit logs** -- fix workloads that violate the target level

2. **Enable enforce mode** -- once all workloads are compliant

```bash
# Enable enforcement after validating no violations
kubectl label namespace my-app \
  pod-security.kubernetes.io/enforce=baseline
```

1. **Progressively tighten** -- move from Baseline to Restricted where appropriate

### How PSA Evaluates Workload Resources

When you create a **Deployment**, **ReplicaSet**, **Job**, **StatefulSet**, **DaemonSet**, or **CronJob**, PSA evaluates the **pod template** within the resource. This is important to understand:

- The workload resource itself (e.g., the Deployment) will be **created successfully**
- If the pod template violates enforce mode, the **pods will fail to be created** by the controller
- In audit/warn modes, warnings appear when the workload resource is created, alerting you to potential issues before pods are scheduled

```bash
# This Deployment will be created, but its pods will be rejected
# if the namespace enforces restricted and the pod spec is non-compliant
kubectl apply -f deployment-with-violations.yaml
# Warning: would violate PodSecurity "restricted:v1.30": ...
```

## Practice Example

**Scenario:** You manage a cluster with three environments. You need to configure appropriate Pod Security Admission for each namespace and deploy a compliant application to the production namespace.

```yaml
# Step 1: Create namespaces with appropriate PSA labels
---
apiVersion: v1
kind: Namespace
metadata:
  name: dev
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30
---
apiVersion: v1
kind: Namespace
metadata:
  name: staging
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.30
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30
---
apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.30
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30
```

```yaml
# Step 2: Deploy a Restricted-compliant application to prod
apiVersion: apps/v1
kind: Deployment
metadata:
  name: secure-api
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: secure-api
  template:
    metadata:
      labels:
        app: secure-api
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65534
        runAsGroup: 65534
        fsGroup: 65534
        seccompProfile:
          type: RuntimeDefault
      automountServiceAccountToken: false
      containers:
        - name: api
          image: myregistry/secure-api:2.1.0
          ports:
            - containerPort: 8443
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          volumeMounts:
            - name: tmp
              mountPath: /tmp
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
      volumes:
        - name: tmp
          emptyDir: {}
```

```bash
# Step 3: Verify enforcement
# This should succeed in prod (restricted-compliant):
kubectl apply -f secure-api-deployment.yaml

# This would FAIL in prod (violates restricted):
kubectl run test-pod --image=nginx -n prod
# Error: pods "test-pod" is forbidden: violates PodSecurity "restricted:v1.30":
#   allowPrivilegeEscalation != false, runAsNonRoot != true, ...

# Dry-run to test without actually creating:
kubectl label --dry-run=server --overwrite ns staging \
  pod-security.kubernetes.io/enforce=restricted
```

## Key Points to Remember

1. **PSA is built-in and enabled by default** since Kubernetes v1.23. No additional installation or CRDs are needed.

2. **Three modes, three levels** -- modes are `enforce` (reject), `audit` (log), and `warn` (user warning); levels are `privileged`, `baseline`, and `restricted`.

3. **Namespace labels are the configuration mechanism** -- PSA is configured entirely through labels on namespace objects, not through separate policy resources.

4. **Use warn + audit before enforce** -- always test with non-blocking modes first to identify workloads that would be affected before enabling enforcement.

5. **Workload controllers create the pods, not you** -- when a Deployment violates enforce mode, the Deployment itself is created but the underlying pods are rejected. Check ReplicaSet events for errors.

6. **Version pinning prevents surprises** -- always include the `-version` label (e.g., `enforce-version: v1.30`) to lock evaluation to a specific PSS version.

7. **Exemptions are cluster-level only** -- you cannot configure exemptions per-namespace through labels; they are set in the AdmissionConfiguration file passed to kube-apiserver.

## Study Resources

- [Pod Security Admission - Official Documentation](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Enforce Pod Security Standards with Namespace Labels](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/)
- [Enforce Pod Security Standards with Admission Controller](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-admission-controller/)
- [Migrate from PodSecurityPolicy to Pod Security Admission](https://kubernetes.io/docs/tasks/configure-pod-container/migrate-from-psp/)
- [Pod Security Admission Configuration](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#podsecurity)

## Hands-On Practice

Practice exercises for Pod Security Admissions are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
