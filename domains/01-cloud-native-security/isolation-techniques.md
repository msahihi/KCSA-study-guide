# Isolation Techniques

## Overview

Isolation techniques are fundamental to cloud native security because Kubernetes, by default, allows broad communication and resource sharing between workloads. Without explicit isolation controls, a compromised workload can move laterally across namespaces, consume shared resources, and access other tenants' data. Isolation operates at multiple levels -- logical (namespaces), network (Network Policies), runtime (seccomp, AppArmor, SELinux), sandbox (gVisor, Kata Containers), and resource (cgroups, quotas) -- and the KCSA exam tests your understanding of when and how to apply each technique.

The core principle is **least privilege at every layer**: every workload should have access only to the namespaces, network endpoints, system calls, and compute resources it strictly requires.

## Key Topics

### Namespace Isolation

**Namespaces** provide logical isolation within a Kubernetes cluster. They partition cluster resources into virtual sub-clusters and serve as the primary boundary for RBAC, resource quotas, and Pod Security Standards.

**What namespaces isolate:**

- RBAC permissions (Roles and RoleBindings are namespace-scoped)
- Resource quotas and limit ranges
- Pod Security Standards (applied per namespace)
- Service DNS scope (`service-name.namespace.svc.cluster.local`)
- Default network scope (though pods can communicate cross-namespace by default)

**What namespaces do NOT isolate by default:**

- Network traffic (pods in different namespaces can communicate unless Network Policies restrict it)
- Node resources (pods from different namespaces share the same nodes)
- Cluster-scoped resources (ClusterRoles, PersistentVolumes, Nodes)

**Example -- Creating isolated namespaces with RBAC and security labels:**

```yaml
# Namespace with Pod Security Standards and resource isolation
apiVersion: v1
kind: Namespace
metadata:
  name: team-alpha
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
    team: alpha
---
# RBAC: team-alpha can only access their own namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: team-alpha
  name: team-alpha-developer
rules:
- apiGroups: ["", "apps", "batch"]
  resources: ["pods", "deployments", "services", "configmaps", "jobs"]
  verbs: ["get", "list", "watch", "create", "update", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: team-alpha-developers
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

**Example -- Resource quota per namespace:**

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: team-alpha-quota
  namespace: team-alpha
spec:
  hard:
    requests.cpu: "4"
    requests.memory: 8Gi
    limits.cpu: "8"
    limits.memory: 16Gi
    pods: "20"
    services: "10"
    secrets: "20"
    configmaps: "20"
```

> **Exam tip:** Namespaces provide logical isolation but **not network isolation by default**. You must combine namespaces with Network Policies for true workload isolation.

---

### Network Isolation (Network Policies)

**Network Policies** are the primary mechanism for network isolation in Kubernetes. They control traffic flow between pods (east-west traffic) and between pods and external endpoints (north-south traffic).

**Key concepts:**

- By default, all pods in a Kubernetes cluster can communicate with all other pods
- Network Policies are **additive** -- they define what traffic is allowed
- A pod with no Network Policies selecting it allows all traffic
- Once any Network Policy selects a pod, all traffic not explicitly allowed is **denied**
- Network Policies require a CNI plugin that supports them (Calico, Cilium, Weave Net)

**Example -- Default deny all traffic in a namespace:**

```yaml
# Deny all ingress traffic
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress

---
# Deny all egress traffic
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
```

**Example -- Allow specific traffic patterns:**

```yaml
# Allow frontend pods to receive traffic on port 8080
# Allow frontend pods to connect to backend on port 3000
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-policy
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: frontend
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
    ports:
    - protocol: TCP
      port: 8080
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: backend
    ports:
    - protocol: TCP
      port: 3000
  # Allow DNS resolution
  - to:
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
```

**Network isolation architecture:**

```
+------------------+     +------------------+     +------------------+
|   ingress-nginx  |     |   production     |     |   database       |
|   namespace      |     |   namespace      |     |   namespace      |
|                  |     |                  |     |                  |
|  +-----------+   |     |  +-----------+   |     |  +-----------+   |
|  | ingress   |---+---->|  | frontend  |---+---->|  | postgres  |   |
|  | controller|   |     |  | :8080     |   |     |  | :5432     |   |
|  +-----------+   |     |  +-----------+   |     |  +-----------+   |
|                  |     |       |          |     |       ^          |
|                  |     |       v          |     |       |          |
|                  |     |  +-----------+   |     |       |          |
|                  |     |  | backend   |---+-----+-------+          |
|                  |     |  | :3000     |   |     |                  |
|                  |     |  +-----------+   |     |                  |
+------------------+     +------------------+     +------------------+

Network Policies enforce:
- ingress -> frontend  (only on port 8080)
- frontend -> backend  (only on port 3000)
- backend -> postgres  (only on port 5432)
- All other traffic is DENIED
```

> **Exam tip:** Remember that Network Policies require a compatible CNI plugin. The default kubenet CNI does **not** support Network Policies.

---

### Runtime Isolation (seccomp, AppArmor, SELinux)

Runtime isolation restricts what actions containers can perform at the Linux kernel level. These controls limit the system calls, file access, and capabilities available to containerized processes.

#### seccomp (Secure Computing Mode)

**seccomp** restricts which system calls a container can make. Kubernetes supports seccomp profiles through the SecurityContext.

**Profile types:**

- **RuntimeDefault** -- the container runtime's default seccomp profile (recommended baseline)
- **Localhost** -- a custom profile loaded on the node
- **Unconfined** -- no seccomp filtering (not recommended)

**Example -- Applying seccomp profiles:**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: seccomp-pod
spec:
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: myapp:v1.0
    securityContext:
      allowPrivilegeEscalation: false
```

**Example -- Custom seccomp profile (loaded at `/var/lib/kubelet/seccomp/profiles/`):**

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [
    {
      "names": [
        "read", "write", "open", "close", "stat", "fstat",
        "mmap", "mprotect", "munmap", "brk", "ioctl",
        "access", "pipe", "select", "sched_yield",
        "socket", "connect", "accept", "sendto", "recvfrom",
        "bind", "listen", "getpid", "exit_group"
      ],
      "action": "SCMP_ACT_ALLOW"
    }
  ]
}
```

```yaml
# Using a custom seccomp profile
apiVersion: v1
kind: Pod
metadata:
  name: custom-seccomp-pod
spec:
  securityContext:
    seccompProfile:
      type: Localhost
      localhostProfile: profiles/custom-profile.json
  containers:
  - name: app
    image: myapp:v1.0
```

#### AppArmor

**AppArmor** is a Linux Security Module that restricts programs' capabilities with per-program profiles. It controls file access, network access, and capability usage.

**Example -- Applying AppArmor profile to a pod (Kubernetes v1.30):**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-pod
spec:
  securityContext:
    appArmorProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: myapp:v1.0
```

> **Note:** As of Kubernetes v1.30, AppArmor support uses the `securityContext.appArmorProfile` field. The older annotation-based approach (`container.apparmor.security.beta.kubernetes.io/<container>`) is deprecated.

#### SELinux

**SELinux (Security-Enhanced Linux)** enforces mandatory access control policies. It assigns labels to processes and files and enforces rules about which labels can access which resources.

**Example -- SELinux options in a pod:**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: selinux-pod
spec:
  securityContext:
    seLinuxOptions:
      level: "s0:c123,c456"
  containers:
  - name: app
    image: myapp:v1.0
    securityContext:
      seLinuxOptions:
        type: "container_t"
```

**Comparison of runtime isolation mechanisms:**

| Feature | seccomp | AppArmor | SELinux |
|---------|---------|----------|---------|
| **What it restricts** | System calls | File/network access + capabilities | Label-based mandatory access control |
| **Granularity** | System call level | Path and capability level | Label and context level |
| **Default in K8s** | RuntimeDefault available | Runtime-dependent | Runtime-dependent |
| **Configuration** | JSON profile | Text profile | Policy modules |
| **Overhead** | Very low | Low | Moderate |

---

### Container Sandboxing (gVisor, Kata Containers)

Standard containers share the host kernel, which means a kernel exploit in one container can compromise all containers on the same node. **Container sandboxing** adds an additional isolation layer between the container and the host kernel.

#### gVisor

**gVisor** is a user-space kernel that intercepts system calls from the container and handles them in a sandboxed environment. It implements a significant portion of the Linux system call interface without passing calls directly to the host kernel.

```
Standard Container:          gVisor Container:
+----------------+           +----------------+
| Application    |           | Application    |
+----------------+           +----------------+
| Container      |           | gVisor Sentry  |  <-- User-space kernel
| Runtime (runc) |           | (intercepts    |
+----------------+           |  syscalls)     |
| Host Kernel    |           +----------------+
+----------------+           | Host Kernel    |
                             +----------------+
```

**Example -- Using gVisor with Kubernetes (RuntimeClass):**

```yaml
# Define the RuntimeClass
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc

---
# Use gVisor for a pod
apiVersion: v1
kind: Pod
metadata:
  name: sandboxed-pod
spec:
  runtimeClassName: gvisor
  containers:
  - name: app
    image: myapp:v1.0
```

#### Kata Containers

**Kata Containers** run each container inside a lightweight virtual machine, providing hardware-level isolation through a dedicated kernel per pod.

```
Standard Container:          Kata Container:
+----------------+           +----------------------------+
| Application    |           | +------------------------+ |
+----------------+           | | Application            | |
| Container      |           | +------------------------+ |
| Runtime (runc) |           | | Guest Kernel           | |
+----------------+           | +------------------------+ |
| Host Kernel    |           | | Lightweight VM (QEMU)  | |
+----------------+           +----------------------------+
                             | Host Kernel                |
                             +----------------------------+
```

**Example -- Using Kata Containers with Kubernetes:**

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: kata
handler: kata-qemu

---
apiVersion: v1
kind: Pod
metadata:
  name: vm-isolated-pod
spec:
  runtimeClassName: kata
  containers:
  - name: app
    image: myapp:v1.0
```

**When to use container sandboxing:**

| Scenario | Recommended Sandbox |
|----------|-------------------|
| Running untrusted code / multi-tenant | gVisor or Kata Containers |
| Compliance requiring strong isolation | Kata Containers (VM-level) |
| Performance-sensitive with some isolation | gVisor (lower overhead than Kata) |
| Trusted internal workloads | Standard runtime (runc) is usually sufficient |

> **Exam tip:** Know that **RuntimeClass** is the Kubernetes mechanism for selecting different container runtimes (runc, gVisor, Kata) per pod.

---

### Resource Isolation (cgroups, Resource Quotas, Limit Ranges)

Resource isolation prevents workloads from consuming more than their fair share of compute resources, protecting against both accidental resource exhaustion and deliberate denial-of-service attacks.

#### cgroups (Control Groups)

**cgroups** are a Linux kernel feature that limits, accounts for, and isolates resource usage (CPU, memory, disk I/O, network) of process groups. Kubernetes uses cgroups to enforce resource limits on containers.

- **cgroups v1** -- legacy, used by most existing clusters
- **cgroups v2** -- unified hierarchy, better resource management, required for some Kubernetes features

#### Resource Quotas

**ResourceQuotas** limit the total resources that can be consumed in a namespace.

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: compute-quota
  namespace: team-beta
spec:
  hard:
    requests.cpu: "10"
    requests.memory: 20Gi
    limits.cpu: "20"
    limits.memory: 40Gi
    pods: "50"
    persistentvolumeclaims: "10"
    services.loadbalancers: "2"
    services.nodeports: "0"    # Prevent NodePort services
```

#### Limit Ranges

**LimitRanges** set default and maximum resource requests/limits for individual containers in a namespace.

```yaml
apiVersion: v1
kind: LimitRange
metadata:
  name: resource-limits
  namespace: team-beta
spec:
  limits:
  - type: Container
    default:
      cpu: "500m"
      memory: "256Mi"
    defaultRequest:
      cpu: "100m"
      memory: "128Mi"
    max:
      cpu: "2"
      memory: "2Gi"
    min:
      cpu: "50m"
      memory: "64Mi"
  - type: Pod
    max:
      cpu: "4"
      memory: "4Gi"
```

**How resource isolation layers work together:**

```
+------------------------------------------------------+
|  Namespace: team-beta                                |
|                                                      |
|  ResourceQuota (namespace-wide limit):               |
|    Total CPU: 10 cores, Total Memory: 20Gi           |
|                                                      |
|  LimitRange (per-container defaults and limits):     |
|    Default: 500m CPU, 256Mi memory                   |
|    Max: 2 CPU, 2Gi memory                            |
|                                                      |
|  +---------------+  +---------------+                |
|  | Pod A         |  | Pod B         |                |
|  | CPU: 500m     |  | CPU: 1000m    |  Each pod's   |
|  | Mem: 256Mi    |  | Mem: 512Mi    |  limits are    |
|  | (cgroups      |  | (cgroups      |  enforced by   |
|  |  enforced)    |  |  enforced)    |  Linux cgroups |
|  +---------------+  +---------------+                |
+------------------------------------------------------+
```

---

### Multi-Tenancy Approaches

Multi-tenancy in Kubernetes refers to sharing a cluster among multiple users, teams, or applications. There are two primary approaches:

#### Soft Multi-Tenancy (Namespace-Based)

Multiple tenants share the same cluster, isolated by namespaces, RBAC, Network Policies, and resource quotas.

```
+===================================================+
|                  Shared Cluster                    |
|                                                    |
|  +-------------+  +-------------+  +------------+ |
|  | Namespace:  |  | Namespace:  |  | Namespace: | |
|  | team-alpha  |  | team-beta   |  | team-gamma | |
|  |             |  |             |  |            | |
|  | RBAC ✓      |  | RBAC ✓      |  | RBAC ✓     | |
|  | NetPol ✓    |  | NetPol ✓    |  | NetPol ✓   | |
|  | Quota ✓     |  | Quota ✓     |  | Quota ✓    | |
|  | PSS ✓       |  | PSS ✓       |  | PSS ✓      | |
|  +-------------+  +-------------+  +------------+ |
|                                                    |
|  Shared: Nodes, Control Plane, CNI, DNS            |
+===================================================+
```

**Advantages:** Lower cost, efficient resource utilization, simpler management
**Disadvantages:** Weaker isolation, shared failure domain, noisy neighbor risk

#### Hard Multi-Tenancy (Cluster-per-Tenant)

Each tenant gets a dedicated cluster with complete isolation.

```
+==================+  +==================+  +==================+
|  Cluster:        |  |  Cluster:        |  |  Cluster:        |
|  team-alpha      |  |  team-beta       |  |  team-gamma      |
|                  |  |                  |  |                  |
|  Own control     |  |  Own control     |  |  Own control     |
|  plane           |  |  plane           |  |  plane           |
|  Own nodes       |  |  Own nodes       |  |  Own nodes       |
|  Own networking  |  |  Own networking  |  |  Own networking  |
|  Own storage     |  |  Own storage     |  |  Own storage     |
+==================+  +==================+  +==================+
```

**Advantages:** Strongest isolation, independent failure domains, independent upgrades
**Disadvantages:** Higher cost, operational overhead, resource inefficiency

#### Virtual Clusters (Emerging Approach)

Tools like **vCluster** create virtual Kubernetes clusters inside namespaces of a host cluster, providing a middle ground.

```
+===================================================+
|              Host Cluster                          |
|                                                    |
|  +-------------+  +-------------+  +------------+ |
|  | vCluster A  |  | vCluster B  |  | vCluster C | |
|  | (own API    |  | (own API    |  | (own API   | |
|  |  server,    |  |  server,    |  |  server,   | |
|  |  RBAC,      |  |  RBAC,      |  |  RBAC,     | |
|  |  resources) |  |  resources) |  |  resources)| |
|  +-------------+  +-------------+  +------------+ |
|                                                    |
|  Shared: Host nodes, host networking               |
+===================================================+
```

**Comparison of multi-tenancy approaches:**

| Aspect | Soft Tenancy | Hard Tenancy | Virtual Clusters |
|--------|-------------|-------------|-----------------|
| **Isolation strength** | Medium | Strong | Medium-Strong |
| **Cost** | Low | High | Medium |
| **Operational complexity** | Low | High | Medium |
| **Customization per tenant** | Limited | Full | Moderate |
| **Blast radius** | Shared cluster | Single cluster | Namespace |
| **Best for** | Trusted teams | Untrusted tenants, compliance | Platform teams |

---

## Practice Example

**Scenario:** A SaaS company hosts multiple customer workloads on a shared Kubernetes cluster. They need to implement comprehensive isolation to prevent cross-tenant access.

**Step 1 -- Namespace and RBAC isolation:**

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: customer-acme
  labels:
    pod-security.kubernetes.io/enforce: restricted
    tenant: acme
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: customer-acme
  name: acme-workload-role
rules:
- apiGroups: ["", "apps"]
  resources: ["pods", "deployments", "services", "configmaps"]
  verbs: ["get", "list", "watch", "create", "update", "delete"]
```

**Step 2 -- Network isolation (default deny + allow only intra-tenant):**

```yaml
# Default deny all traffic in the tenant namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: customer-acme
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress

---
# Allow intra-namespace traffic and DNS
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-intra-namespace
  namespace: customer-acme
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
  - to:
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
```

**Step 3 -- Resource isolation:**

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: acme-quota
  namespace: customer-acme
spec:
  hard:
    requests.cpu: "4"
    requests.memory: 8Gi
    limits.cpu: "8"
    limits.memory: 16Gi
    pods: "25"
---
apiVersion: v1
kind: LimitRange
metadata:
  name: acme-limits
  namespace: customer-acme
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
      cpu: "1"
      memory: "1Gi"
```

**Step 4 -- Runtime isolation with sandboxing:**

```yaml
# For high-security tenants, use gVisor
apiVersion: v1
kind: Pod
metadata:
  name: acme-app
  namespace: customer-acme
spec:
  runtimeClassName: gvisor
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: registry.company.com/acme/app:v2.1
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
```

---

## Key Points to Remember

1. **Namespaces provide logical isolation, not network isolation.** Pods in different namespaces can communicate by default. You must apply Network Policies for network isolation.

2. **Default-deny Network Policies are the starting point for network isolation.** Apply a default-deny policy first, then add allow rules for legitimate traffic flows. Remember to allow DNS (port 53) in egress rules.

3. **seccomp RuntimeDefault should be the minimum runtime isolation.** It is built into Kubernetes and requires no additional configuration. Custom profiles provide tighter restrictions.

4. **RuntimeClass selects the container runtime per pod.** Use it to choose between runc (standard), gVisor (user-space kernel), or Kata Containers (VM isolation) based on workload sensitivity.

5. **Resource Quotas operate at the namespace level; LimitRanges operate at the container/pod level.** Use both together to prevent resource exhaustion. LimitRanges set defaults so pods without explicit resource requests still have limits.

6. **Soft multi-tenancy (shared cluster) requires namespaces + RBAC + Network Policies + quotas + Pod Security Standards.** All five are needed for adequate isolation. Hard multi-tenancy (separate clusters) provides stronger isolation at higher cost.

7. **AppArmor and SELinux are complementary to seccomp.** seccomp restricts system calls; AppArmor/SELinux restrict file and resource access. Use them together for defense in depth.

---

## Study Resources

- [Kubernetes Documentation: Namespaces](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/)
- [Kubernetes Documentation: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes Documentation: Restrict a Container's Syscalls with seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)
- [Kubernetes Documentation: RuntimeClass](https://kubernetes.io/docs/concepts/containers/runtime-class/)
- [Kubernetes Documentation: Resource Quotas](https://kubernetes.io/docs/concepts/policy/resource-quotas/)
- [Kubernetes Documentation: Limit Ranges](https://kubernetes.io/docs/concepts/policy/limit-range/)
- [Kubernetes Multi-Tenancy Documentation](https://kubernetes.io/docs/concepts/security/multi-tenancy/)
- [gVisor Documentation](https://gvisor.dev/docs/)
- [Kata Containers Documentation](https://katacontainers.io/docs/)

---

## Hands-On Practice

- [Lab: Namespace Isolation](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Create isolated namespaces with RBAC, quotas, and Pod Security Standards
- [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Implement default-deny and allow-list Network Policies
- [Lab: Runtime Security](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Apply seccomp profiles and explore RuntimeClass configuration
