# Container Runtime Security

## Overview

The **container runtime** is the software responsible for running containers on each node. Kubernetes interacts with the container runtime through the **Container Runtime Interface (CRI)**, an abstraction layer that allows different runtimes to be used interchangeably. The most common production runtime is **containerd**, though alternatives like CRI-O are also widely used. Container runtime security is fundamental because the runtime is the last line of defense between a containerized workload and the host operating system.

Understanding runtime security includes knowing how to choose appropriate runtimes for different workload sensitivity levels, how to apply kernel-level security mechanisms (seccomp, AppArmor, SELinux), and how sandboxed runtimes provide stronger isolation for untrusted workloads.

## Key Topics

### Container Runtime Interface (CRI)

```
kubelet
   |
   v
+-------+
|  CRI  |  (gRPC-based interface)
+---+---+
    |
    +------> containerd (most common)
    +------> CRI-O (lightweight alternative)
    +------> Other CRI-compliant runtimes
                |
                v
          +----------+
          |   OCI    |  (Open Container Initiative)
          | Runtime  |
          +----+-----+
               |
               +----> runc (default, standard Linux containers)
               +----> runsc (gVisor, sandboxed)
               +----> kata-runtime (Kata Containers, VM-based)
```

- **CRI** defines how kubelet communicates with the container runtime (image pulling, container lifecycle).
- **OCI Runtime Spec** defines how low-level runtimes (runc, runsc, kata) create and manage containers.
- Kubernetes v1.30 uses **containerd** as the default runtime (dockershim was removed in v1.24).

### containerd Security

**containerd** is the industry-standard container runtime used in most Kubernetes deployments.

```bash
# Verify the container runtime in use
kubectl get nodes -o wide
# Look at the CONTAINER-RUNTIME column

# Check containerd configuration
cat /etc/containerd/config.toml
```

```toml
# /etc/containerd/config.toml - Security-relevant settings
version = 2

[plugins."io.containerd.grpc.v1.cri"]
  # Do not disable AppArmor
  disable_apparmor = false

  # Restrict registries to trusted sources
  [plugins."io.containerd.grpc.v1.cri".registry]
    [plugins."io.containerd.grpc.v1.cri".registry.mirrors]
      [plugins."io.containerd.grpc.v1.cri".registry.mirrors."docker.io"]
        endpoint = ["https://registry-1.docker.io"]

  # Default runtime configuration
  [plugins."io.containerd.grpc.v1.cri".containerd]
    default_runtime_name = "runc"
    [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]
      runtime_type = "io.containerd.runc.v2"
      [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]
        SystemdCgroup = true
```

**containerd security best practices:**

- Keep containerd updated to the latest patch version.
- Restrict access to the containerd socket (`/run/containerd/containerd.sock`) -- only root and the kubelet should have access.
- Use **systemd cgroups** for proper resource isolation.
- Configure **image pull policies** and trusted registries.

### RuntimeClasses

**RuntimeClass** allows you to select different container runtimes for different workloads. This is key for defense in depth -- run untrusted workloads in sandboxed runtimes.

```yaml
# Define a RuntimeClass for gVisor
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc        # Must match containerd configuration
scheduling:
  nodeSelector:
    runtime: gvisor   # Only schedule on nodes with gVisor installed
---
# Define a RuntimeClass for Kata Containers
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: kata
handler: kata-runtime
```

```yaml
# Use a RuntimeClass in a Pod
apiVersion: v1
kind: Pod
metadata:
  name: sandboxed-pod
spec:
  runtimeClassName: gvisor    # Run this pod in a gVisor sandbox
  containers:
  - name: untrusted-app
    image: untrusted/app:latest
```

### Sandboxed Runtimes

Standard containers (runc) share the host kernel. Sandboxed runtimes provide **stronger isolation** by adding an additional boundary between the container and the host.

#### gVisor (runsc)

```
Standard Container (runc):        gVisor Container (runsc):
+-------------------+             +-------------------+
| Container Process |             | Container Process |
+-------------------+             +-------------------+
        |                                 |
        | System calls                    | System calls
        v                                v
+-------------------+             +-------------------+
|   Host Kernel     |             |  gVisor Sentry    |  <-- Intercepts syscalls
+-------------------+             | (user-space kernel)|
                                  +-------------------+
                                          |
                                          | Limited syscalls
                                          v
                                  +-------------------+
                                  |   Host Kernel     |
                                  +-------------------+
```

- **gVisor** implements a user-space kernel (Sentry) that intercepts container system calls.
- Only a **limited subset** of host syscalls are passed through to the real kernel.
- Provides strong isolation with **lower overhead than VMs** but higher than standard containers.
- Best for: multi-tenant environments, running untrusted code.

#### Kata Containers

```
Standard Container (runc):        Kata Container:
+-------------------+             +-------------------+
| Container Process |             | Container Process |
+-------------------+             +-------------------+
        |                                 |
        v                                 v
+-------------------+             +-------------------+
|   Host Kernel     |             |  Guest Kernel     |  <-- Lightweight VM
+-------------------+             +-------------------+
                                          |
                                          v
                                  +-------------------+
                                  | Hypervisor (QEMU) |
                                  +-------------------+
                                          |
                                          v
                                  +-------------------+
                                  |   Host Kernel     |
                                  +-------------------+
```

- **Kata Containers** run each container (or pod) inside a lightweight **virtual machine**.
- Provides **hardware-level isolation** -- the strongest container isolation available.
- Higher resource overhead than gVisor but provides VM-level security boundaries.
- Best for: highest-security workloads, compliance requirements, running truly untrusted code.

#### Comparison of Runtimes

| Feature | runc (standard) | gVisor (runsc) | Kata Containers |
|---------|----------------|----------------|-----------------|
| Isolation Level | Namespace + cgroup | User-space kernel | Hardware VM |
| Kernel Sharing | Shared host kernel | Intercepted syscalls | Separate guest kernel |
| Performance | Fastest | Moderate overhead | Higher overhead |
| Syscall Coverage | Full | Partial (~70%) | Full (guest kernel) |
| Best For | Trusted workloads | Multi-tenant, untrusted | Highest security needs |
| Attack Surface | Largest | Reduced | Smallest |

### Container Isolation Mechanisms

Even with the standard runc runtime, Linux provides multiple isolation mechanisms:

#### Linux Namespaces

```
Container Namespaces:
+----------+  +----------+  +----------+
|   PID    |  |  Network |  |  Mount   |
| (process)|  |  (net)   |  | (files)  |
+----------+  +----------+  +----------+
+----------+  +----------+  +----------+
|   UTS    |  |   IPC    |  |  User    |
| (hostname)|  |(messaging)|  |(uid/gid)|
+----------+  +----------+  +----------+
```

- **PID namespace**: Process isolation -- container can only see its own processes.
- **Network namespace**: Network isolation -- each container gets its own network stack.
- **Mount namespace**: Filesystem isolation -- container has its own mount points.
- **User namespace**: UID/GID mapping -- container root can map to non-root on host.

#### Control Groups (cgroups)

```yaml
# Resource limits enforced via cgroups
resources:
  limits:
    cpu: "500m"
    memory: "128Mi"
  requests:
    cpu: "250m"
    memory: "64Mi"
```

- Cgroups **limit and monitor** resource usage (CPU, memory, I/O).
- Prevent containers from consuming all host resources (DoS protection).

### Seccomp Profiles

**Seccomp** (Secure Computing Mode) restricts which **system calls** a container can make.

```yaml
# Pod with a seccomp profile
apiVersion: v1
kind: Pod
metadata:
  name: seccomp-pod
spec:
  securityContext:
    seccompProfile:
      type: RuntimeDefault    # Use the container runtime's default seccomp profile
  containers:
  - name: app
    image: nginx:1.27
```

```yaml
# Custom seccomp profile (restrict specific syscalls)
apiVersion: v1
kind: Pod
metadata:
  name: custom-seccomp-pod
spec:
  securityContext:
    seccompProfile:
      type: Localhost
      localhostProfile: profiles/custom-profile.json  # Path relative to kubelet's seccomp directory
  containers:
  - name: app
    image: nginx:1.27
```

```json
// /var/lib/kubelet/seccomp/profiles/custom-profile.json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [
    {
      "names": ["read", "write", "exit", "exit_group", "openat",
                "close", "fstat", "mmap", "mprotect", "brk",
                "nanosleep", "epoll_wait", "accept4", "bind",
                "listen", "socket", "setsockopt"],
      "action": "SCMP_ACT_ALLOW"
    }
  ]
}
```

**Seccomp profile types:**

| Type | Description |
|------|-------------|
| `RuntimeDefault` | Uses the runtime's built-in default profile (recommended baseline) |
| `Localhost` | Uses a custom profile stored on the node |
| `Unconfined` | No seccomp filtering (least secure) |

### AppArmor Profiles

**AppArmor** is a Linux security module that restricts what files, network resources, and capabilities a process can access.

```yaml
# Pod with AppArmor profile (v1.30 - using securityContext)
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-pod
spec:
  containers:
  - name: app
    image: nginx:1.27
    securityContext:
      appArmorProfile:
        type: RuntimeDefault    # Use the runtime's default AppArmor profile
```

```yaml
# Pod with a custom AppArmor profile
apiVersion: v1
kind: Pod
metadata:
  name: custom-apparmor-pod
spec:
  containers:
  - name: app
    image: nginx:1.27
    securityContext:
      appArmorProfile:
        type: Localhost
        localhostProfile: k8s-custom-profile   # Profile loaded on the node
```

```bash
# Load a custom AppArmor profile on the node
sudo apparmor_parser -r /etc/apparmor.d/k8s-custom-profile

# Verify loaded profiles
sudo aa-status
```

**AppArmor profile types (similar to seccomp):**

| Type | Description |
|------|-------------|
| `RuntimeDefault` | Runtime's default AppArmor profile |
| `Localhost` | Custom profile loaded on the node |
| `Unconfined` | No AppArmor restrictions |

### Runtime Security Tools

| Tool | Purpose | How It Works |
|------|---------|-------------- |
| **Falco** | Runtime threat detection | Monitors syscalls for suspicious activity |
| **Tracee** | Runtime security and forensics | eBPF-based syscall tracing |
| **Tetragon** | Runtime enforcement | eBPF-based policy enforcement (Cilium) |
| **Sysdig** | Container monitoring and security | Syscall capture and analysis |

```bash
# Example: Falco detecting a shell spawned in a container
# Falco rule triggers when /bin/bash or /bin/sh runs inside a container
# Output: "Shell spawned in a container (user=root container=nginx)"
```

## Practice Example

**Scenario:** Configure a cluster to run untrusted workloads in gVisor sandboxes while trusted workloads use the standard runtime.

```yaml
# Step 1: Configure containerd to support gVisor
# Add to /etc/containerd/config.toml
# [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
#   runtime_type = "io.containerd.runsc.v1"
```

```yaml
# Step 2: Create a RuntimeClass for gVisor
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
```

```yaml
# Step 3: Deploy an untrusted workload with gVisor
apiVersion: v1
kind: Pod
metadata:
  name: untrusted-workload
  namespace: sandbox
spec:
  runtimeClassName: gvisor
  securityContext:
    seccompProfile:
      type: RuntimeDefault
    runAsNonRoot: true
    runAsUser: 1000
  containers:
  - name: app
    image: untrusted/app:1.0
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      limits:
        cpu: "500m"
        memory: "256Mi"
```

```yaml
# Step 4: Deploy a trusted workload with the standard runtime (no runtimeClassName)
apiVersion: v1
kind: Pod
metadata:
  name: trusted-workload
  namespace: production
spec:
  securityContext:
    seccompProfile:
      type: RuntimeDefault
    runAsNonRoot: true
  containers:
  - name: app
    image: internal/trusted-app:2.0
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop:
        - ALL
```

```bash
# Step 5: Verify the runtime being used
kubectl get pod untrusted-workload -o jsonpath='{.spec.runtimeClassName}'
# Output: gvisor

kubectl get pod trusted-workload -o jsonpath='{.spec.runtimeClassName}'
# Output: (empty - uses default runc)
```

## Key Points to Remember

- Kubernetes uses the **Container Runtime Interface (CRI)** to communicate with runtimes -- containerd is the standard runtime in v1.30.
- **RuntimeClass** allows different pods to use different runtimes -- use sandboxed runtimes for untrusted workloads.
- **gVisor** intercepts syscalls in user-space, reducing the kernel attack surface; **Kata Containers** provides VM-level isolation.
- **Seccomp profiles** restrict which system calls containers can make -- always use at least `RuntimeDefault`.
- **AppArmor profiles** restrict file and network access -- configure at the container level in the securityContext.
- Standard containers rely on **Linux namespaces and cgroups** for isolation, which share the host kernel.
- Runtime security tools like **Falco** can detect suspicious behavior (shell spawning, file access, network connections) at runtime.

## Study Resources

- [Container Runtimes](https://kubernetes.io/docs/setup/production-environment/container-runtimes/)
- [Runtime Class](https://kubernetes.io/docs/concepts/containers/runtime-class/)
- [Restrict a Container's Syscalls with seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)
- [Restrict a Container's Access to Resources with AppArmor](https://kubernetes.io/docs/tutorials/security/apparmor/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [gVisor Documentation](https://gvisor.dev/docs/)
- [Kata Containers Documentation](https://katacontainers.io/docs/)

## Hands-On Practice

- [Lab: Container Runtime Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
