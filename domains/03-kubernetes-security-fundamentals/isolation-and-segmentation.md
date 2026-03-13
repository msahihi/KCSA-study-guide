# Isolation and Segmentation

## Overview

Isolation and segmentation in Kubernetes refers to the set of mechanisms that separate workloads, tenants, and environments from each other to limit blast radius and enforce security boundaries. This includes namespace-based logical isolation, RBAC-scoped access control, resource quotas and limit ranges, network isolation via Network Policies, node-level isolation using taints and tolerations, and runtime isolation technologies. For multi-tenant clusters, layering these mechanisms is essential.

## Key Topics

### Namespace-Based Isolation

Namespaces are the primary unit of logical isolation in Kubernetes. They provide scope for names and a boundary for access control, resource quotas, and network policies.

```yaml
# Create namespaces for different environments/tenants
apiVersion: v1
kind: Namespace
metadata:
  name: team-alpha
  labels:
    team: alpha
    environment: production
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
---
apiVersion: v1
kind: Namespace
metadata:
  name: team-beta
  labels:
    team: beta
    environment: production
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
```

**What namespaces isolate:**

- **Name scoping** -- resources in different namespaces can have the same name
- **RBAC boundaries** -- Roles and RoleBindings are namespace-scoped
- **Resource quotas** -- CPU, memory, and object count limits per namespace
- **Network Policies** -- traffic rules scoped to namespace selectors
- **Pod Security Admissions** -- security levels enforced per namespace
- **Service DNS** -- services are scoped (`service.namespace.svc.cluster.local`)

**What namespaces do NOT isolate:**

- **Network traffic** (by default) -- pods in different namespaces can communicate freely unless Network Policies are applied
- **Node resources** -- pods from any namespace can be scheduled on any node unless node affinity/taints are configured
- **Cluster-scoped resources** -- Nodes, PersistentVolumes, ClusterRoles are shared

### RBAC Per Namespace

Each namespace should have its own RBAC configuration to enforce least privilege:

```yaml
# Team-specific RBAC for namespace isolation
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: team-alpha-developer
  namespace: team-alpha
rules:
  - apiGroups: ["", "apps", "batch"]
    resources: ["pods", "deployments", "services", "configmaps", "jobs"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: team-alpha-developer-binding
  namespace: team-alpha
subjects:
  - kind: Group
    name: team-alpha-devs
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: team-alpha-developer
  apiGroup: rbac.authorization.k8s.io
```

**Key RBAC isolation principles:**

- **No cross-namespace RoleBindings** -- a RoleBinding in namespace A cannot grant access to namespace B
- **Avoid ClusterRoleBindings for tenant users** -- they bypass namespace boundaries
- **Restrict namespace creation** -- prevent tenants from creating their own namespaces
- **Limit who can modify RBAC** in each namespace

### ResourceQuotas

ResourceQuotas limit the total amount of resources that a namespace can consume, preventing any single tenant from monopolizing cluster resources.

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: team-alpha-quota
  namespace: team-alpha
spec:
  hard:
    # Compute resources
    requests.cpu: "4"
    requests.memory: "8Gi"
    limits.cpu: "8"
    limits.memory: "16Gi"
    # Object counts
    pods: "20"
    services: "10"
    secrets: "20"
    configmaps: "20"
    persistentvolumeclaims: "5"
    # Storage
    requests.storage: "50Gi"
    # Prevent creation of LoadBalancer services
    services.loadbalancers: "0"
    services.nodeports: "0"
```

**ResourceQuota enforcement:**

- When a quota is active, every pod must specify resource `requests` and `limits` (or use a LimitRange default)
- Creation requests that would exceed the quota are **rejected**
- Quotas are checked at admission time (not enforced retroactively)

```bash
# View quota usage
kubectl describe resourcequota team-alpha-quota -n team-alpha
```

### LimitRanges

LimitRanges set default, minimum, and maximum resource constraints per pod/container within a namespace.

```yaml
apiVersion: v1
kind: LimitRange
metadata:
  name: team-alpha-limits
  namespace: team-alpha
spec:
  limits:
    # Container-level defaults and constraints
    - type: Container
      default:
        cpu: "500m"
        memory: "256Mi"
      defaultRequest:
        cpu: "100m"
        memory: "128Mi"
      max:
        cpu: "2"
        memory: "4Gi"
      min:
        cpu: "50m"
        memory: "64Mi"
    # Pod-level constraints
    - type: Pod
      max:
        cpu: "4"
        memory: "8Gi"
    # PVC size constraints
    - type: PersistentVolumeClaim
      max:
        storage: "10Gi"
      min:
        storage: "1Gi"
```

**LimitRange behavior:**

- **Defaults are injected** into pods/containers that do not specify resource requests/limits
- **Max/min are validated** at admission time
- Works in conjunction with ResourceQuotas

### Network Isolation via Network Policies

By default, all pods in a Kubernetes cluster can communicate with each other across namespaces. Network Policies restrict this.

```yaml
# Default deny all traffic in a namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: team-alpha
spec:
  podSelector: {}   # Applies to all pods in namespace
  policyTypes:
    - Ingress
    - Egress
---
# Allow traffic only from pods in the same namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-same-namespace
  namespace: team-alpha
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector: {}   # All pods in the same namespace
---
# Allow DNS egress (critical for service discovery)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: team-alpha
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
```

### Node Isolation

Node isolation restricts which pods can run on which nodes, providing hardware-level separation.

#### Taints and Tolerations

Taints on nodes repel pods that do not have matching tolerations.

```bash
# Taint a node for a specific team
kubectl taint nodes node-1 team=alpha:NoSchedule
kubectl taint nodes node-2 team=beta:NoSchedule

# Taint a node for sensitive workloads
kubectl taint nodes secure-node-1 security=high:NoSchedule
```

```yaml
# Pod with toleration for a tainted node
apiVersion: v1
kind: Pod
metadata:
  name: alpha-app
  namespace: team-alpha
spec:
  tolerations:
    - key: "team"
      operator: "Equal"
      value: "alpha"
      effect: "NoSchedule"
  containers:
    - name: app
      image: myapp:1.0
```

**Taint effects:**

| Effect | Behavior |
|--------|----------|
| `NoSchedule` | New pods without matching toleration are not scheduled; existing pods remain |
| `PreferNoSchedule` | Soft version -- scheduler avoids the node but can place pods there if necessary |
| `NoExecute` | Existing pods without matching toleration are **evicted**; new pods are not scheduled |

#### Node Affinity

Node affinity attracts pods to specific nodes based on labels.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  affinity:
    nodeAffinity:
      # Hard requirement -- must schedule on nodes with this label
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
          - matchExpressions:
              - key: security-zone
                operator: In
                values:
                  - high
      # Soft preference -- prefers nodes with this label
      preferredDuringSchedulingIgnoredDuringExecution:
        - weight: 100
          preference:
            matchExpressions:
              - key: topology.kubernetes.io/zone
                operator: In
                values:
                  - us-east-1a
  containers:
    - name: app
      image: secure-app:1.0
```

**Combining taints and affinity for full node isolation:**

- **Taints** prevent unwanted pods (repel everything except pods with the toleration)
- **Node affinity** ensures pods land on the correct nodes (attract to specific nodes)
- Use both together for strict isolation

### Runtime Isolation

Runtime isolation adds an additional layer of security at the container execution level.

#### RuntimeClass

```yaml
# Define a RuntimeClass for sandboxed containers
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
scheduling:
  nodeSelector:
    runtime: gvisor
  tolerations:
    - key: "runtime"
      value: "gvisor"
      effect: "NoSchedule"
---
# Pod using the sandboxed runtime
apiVersion: v1
kind: Pod
metadata:
  name: sandboxed-app
spec:
  runtimeClassName: gvisor
  containers:
    - name: untrusted-app
      image: untrusted-app:1.0
```

**Runtime isolation technologies:**

| Technology | Description | Isolation Level |
|-----------|-------------|----------------|
| **gVisor (runsc)** | Application kernel in userspace -- intercepts syscalls | Strong (reduced syscall surface) |
| **Kata Containers** | Lightweight VMs for each pod | Very strong (hardware-level) |
| **Firecracker** | MicroVMs designed for multi-tenant workloads | Very strong |
| **Default (runc)** | Standard OCI runtime using Linux namespaces/cgroups | Moderate (shared kernel) |

### Multi-Tenancy Patterns

| Pattern | Description | Isolation Level | Complexity |
|---------|-------------|----------------|------------|
| **Namespace per tenant** | Each tenant gets their own namespace with RBAC, quotas, and network policies | Soft | Low |
| **Cluster per tenant** | Each tenant gets a dedicated cluster | Hard | High |
| **Virtual clusters** | Tools like vCluster create virtual control planes within a host cluster | Medium-hard | Medium |
| **Hierarchical namespaces** | HNC creates parent-child namespace relationships with inherited policies | Soft-medium | Medium |

```
Multi-Tenancy Isolation Stack:

┌─────────────────────────────────────────┐
│           Runtime Isolation              │ ◄── gVisor, Kata Containers
├─────────────────────────────────────────┤
│           Node Isolation                 │ ◄── Taints, Tolerations, Affinity
├─────────────────────────────────────────┤
│         Network Isolation                │ ◄── Network Policies
├─────────────────────────────────────────┤
│        Resource Isolation                │ ◄── ResourceQuotas, LimitRanges
├─────────────────────────────────────────┤
│         Access Control                   │ ◄── RBAC (Roles, Bindings)
├─────────────────────────────────────────┤
│       Namespace Isolation                │ ◄── Namespaces, PSA labels
└─────────────────────────────────────────┘
```

## Practice Example

**Scenario:** You are setting up a multi-tenant cluster for two teams. Each team needs their own namespace with full isolation: RBAC, resource quotas, limit ranges, network policies, and node isolation.

```yaml
# Namespace for Team Alpha
apiVersion: v1
kind: Namespace
metadata:
  name: team-alpha
  labels:
    team: alpha
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
---
# ResourceQuota for Team Alpha
apiVersion: v1
kind: ResourceQuota
metadata:
  name: team-alpha-quota
  namespace: team-alpha
spec:
  hard:
    requests.cpu: "8"
    requests.memory: "16Gi"
    limits.cpu: "16"
    limits.memory: "32Gi"
    pods: "50"
    services: "20"
    secrets: "30"
    configmaps: "30"
    persistentvolumeclaims: "10"
---
# LimitRange for Team Alpha
apiVersion: v1
kind: LimitRange
metadata:
  name: team-alpha-limits
  namespace: team-alpha
spec:
  limits:
    - type: Container
      default:
        cpu: "250m"
        memory: "256Mi"
      defaultRequest:
        cpu: "100m"
        memory: "128Mi"
      max:
        cpu: "4"
        memory: "8Gi"
      min:
        cpu: "50m"
        memory: "64Mi"
---
# Default deny all network traffic
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: team-alpha
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
# Allow intra-namespace communication
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-intra-namespace
  namespace: team-alpha
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector: {}
  egress:
    - to:
        - podSelector: {}
    # Allow DNS
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
# RBAC: Team Alpha developer role
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: team-developer
  namespace: team-alpha
rules:
  - apiGroups: ["", "apps", "batch"]
    resources: ["pods", "deployments", "services", "configmaps", "jobs", "cronjobs"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: [""]
    resources: ["pods/log", "pods/portforward"]
    verbs: ["get", "create"]
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "create", "update", "delete"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: team-alpha-devs
  namespace: team-alpha
subjects:
  - kind: Group
    name: team-alpha-developers
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: team-developer
  apiGroup: rbac.authorization.k8s.io
```

```bash
# Node isolation: taint nodes for Team Alpha
kubectl taint nodes node-pool-alpha-1 team=alpha:NoSchedule
kubectl taint nodes node-pool-alpha-2 team=alpha:NoSchedule
kubectl label nodes node-pool-alpha-1 team=alpha
kubectl label nodes node-pool-alpha-2 team=alpha

# Verify isolation
kubectl auth can-i get pods -n team-beta --as=alice
# no (assuming alice is in team-alpha-developers group)

kubectl describe resourcequota team-alpha-quota -n team-alpha
kubectl describe limitrange team-alpha-limits -n team-alpha
```

## Key Points to Remember

1. **Namespaces provide logical isolation, not physical** -- by default, pods in different namespaces can communicate. You must add Network Policies, RBAC, and quotas to achieve real isolation.

2. **Defense in depth** -- effective isolation requires layering multiple mechanisms: namespaces, RBAC, ResourceQuotas, LimitRanges, Network Policies, node taints/affinity, and optionally runtime sandboxing.

3. **ResourceQuotas and LimitRanges work together** -- quotas cap total namespace resource usage; LimitRanges set per-pod/container defaults and bounds. When a quota is active, pods must specify resource requests/limits.

4. **Taints repel, affinity attracts** -- use both together for strict node isolation. A taint alone prevents unwanted pods but does not guarantee desired pods land on that node.

5. **Default deny Network Policies are essential** -- without them, all pod-to-pod traffic is allowed cluster-wide. Start every tenant namespace with a default deny policy for both ingress and egress.

6. **Always allow DNS egress** -- if you create a default deny egress policy, pods will not be able to resolve service names unless you explicitly allow UDP/TCP port 53.

7. **Runtime isolation (gVisor, Kata) provides the strongest workload separation** -- for untrusted workloads, namespace-level isolation is not sufficient. Runtime sandboxing reduces the kernel attack surface.

## Study Resources

- [Namespaces - Official Documentation](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/)
- [Resource Quotas](https://kubernetes.io/docs/concepts/policy/resource-quotas/)
- [Limit Ranges](https://kubernetes.io/docs/concepts/policy/limit-range/)
- [Taints and Tolerations](https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/)
- [Node Affinity](https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/#affinity-and-anti-affinity)
- [Runtime Class](https://kubernetes.io/docs/concepts/containers/runtime-class/)
- [Multi-tenancy Overview](https://kubernetes.io/docs/concepts/security/multi-tenancy/)
- [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## Hands-On Practice

Practice exercises for Isolation and Segmentation are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
