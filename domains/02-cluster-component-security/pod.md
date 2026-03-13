# Pod Security

## Overview

A **Pod** is the smallest deployable unit in Kubernetes, consisting of one or more containers that share networking and storage. Pod security is one of the most critical and frequently tested topics on the KCSA exam. Kubernetes provides **security contexts** at both the pod and container level to control how containers run, and **Pod Security Standards** to enforce security baselines across namespaces. Understanding these mechanisms is essential for preventing privilege escalation, container breakouts, and unauthorized access to host resources.

Every container in a Kubernetes cluster inherits its security posture from its pod's security context configuration. Misconfigured pods -- running as root, with excessive capabilities, or with writable root filesystems -- represent one of the most common attack vectors in Kubernetes environments.

## Key Topics

### Pod Security Context

The **securityContext** field can be set at two levels:

1. **Pod-level** (`spec.securityContext`): Applies to all containers in the pod.
2. **Container-level** (`spec.containers[].securityContext`): Applies to a specific container and **overrides** pod-level settings where both are defined.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
spec:
  # Pod-level security context
  securityContext:
    runAsUser: 1000
    runAsGroup: 3000
    fsGroup: 2000
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault

  containers:
  - name: app
    image: nginx:1.27
    # Container-level security context (overrides pod-level where applicable)
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
```

### SecurityContext Fields Explained

#### runAsUser

Specifies the UID that the container process runs as.

```yaml
securityContext:
  runAsUser: 1000    # Run as UID 1000 (non-root)
```

- If set to `0`, the container runs as **root** (avoid this).
- Best practice: Set to a **non-zero** UID to run as a non-root user.
- This overrides the `USER` directive in the container image's Dockerfile.

#### runAsNonRoot

Ensures the container does not run as the root user (UID 0).

```yaml
securityContext:
  runAsNonRoot: true    # Kubernetes rejects the pod if the image would run as root
```

- If `runAsNonRoot: true` and the image is configured to run as root, the **pod will fail to start**.
- This is a **validation check**, not a runtime enforcement -- it prevents scheduling, not execution.
- Should be combined with `runAsUser` for explicit control.

#### runAsGroup

Specifies the primary GID for all processes in the container.

```yaml
securityContext:
  runAsGroup: 3000    # Primary group GID 3000
```

#### fsGroup

Specifies a supplemental group applied to all volumes mounted in the pod.

```yaml
securityContext:
  fsGroup: 2000    # Files created in volumes will be owned by GID 2000
```

- Kubernetes changes the ownership of all files in mounted volumes to this GID.
- Useful for shared volumes between containers in the same pod.

#### readOnlyRootFilesystem

Makes the container's root filesystem read-only.

```yaml
securityContext:
  readOnlyRootFilesystem: true    # Container cannot write to its filesystem
```

- Prevents attackers from writing malicious binaries, scripts, or configuration changes to the container filesystem.
- Applications that need to write temporary files should use **emptyDir volumes** mounted at specific paths.

```yaml
# Container with read-only root filesystem + writable temp directory
containers:
- name: app
  image: myapp:1.0
  securityContext:
    readOnlyRootFilesystem: true
  volumeMounts:
  - name: tmp
    mountPath: /tmp
volumes:
- name: tmp
  emptyDir: {}
```

#### allowPrivilegeEscalation

Controls whether a child process can gain more privileges than its parent.

```yaml
securityContext:
  allowPrivilegeEscalation: false    # Block setuid binaries and privilege escalation
```

- When `false`, the container cannot use `setuid` or `setgid` binaries to escalate privileges.
- Sets the `no_new_privs` flag on the container process.
- Should **always be set to `false`** unless there is a specific need for privilege escalation.

#### capabilities

Linux capabilities break the monolithic root privilege into smaller units. Containers should drop all capabilities and add only the ones they need.

```yaml
securityContext:
  capabilities:
    drop:
    - ALL                  # Drop ALL capabilities first
    add:
    - NET_BIND_SERVICE     # Then add only what is needed
```

**Dangerous capabilities to watch for:**

| Capability | Risk | Description |
|-----------|------|-------------|
| `SYS_ADMIN` | **Critical** | Near-equivalent to full root; allows mount, cgroup manipulation |
| `NET_ADMIN` | High | Allows network configuration changes, iptables modification |
| `SYS_PTRACE` | High | Allows tracing/debugging processes (can read other container memory) |
| `NET_RAW` | Medium | Allows raw sockets (used for network scanning, packet spoofing) |
| `DAC_OVERRIDE` | Medium | Bypass file permission checks |
| `SYS_MODULE` | **Critical** | Allows loading kernel modules |

```yaml
# INSECURE - Never do this in production
securityContext:
  privileged: true    # Gives the container ALL capabilities + host access
```

- **`privileged: true`** gives the container full access to all host devices and capabilities -- equivalent to running as root on the host.
- This should **never** be used for application workloads.

### Pod Security Standards

**Pod Security Standards (PSS)** define three security levels for pods and are enforced by the built-in **Pod Security Admission** controller. PSS replaced the deprecated PodSecurityPolicy (removed in v1.25).

#### The Three Security Levels

```
+------------------+     +------------------+     +------------------+
|   PRIVILEGED     |     |    BASELINE      |     |   RESTRICTED     |
|                  |     |                  |     |                  |
| Unrestricted     |     | Minimally        |     | Heavily          |
| No restrictions  |     | restrictive      |     | restricted       |
| (for system pods)|     | (prevent known   |     | (pod hardening   |
|                  |     |  escalations)    |     |  best practices) |
+------------------+     +------------------+     +------------------+
   Least Secure              Moderate               Most Secure
```

| Standard | Description | Use Case |
|----------|-------------|----------|
| **Privileged** | No restrictions | System-level workloads (CNI plugins, logging agents) |
| **Baseline** | Prevents known privilege escalations | General-purpose workloads |
| **Restricted** | Follows pod hardening best practices | Security-sensitive workloads |

#### What Each Standard Restricts

| Control | Privileged | Baseline | Restricted |
|---------|-----------|----------|------------|
| HostProcess (Windows) | Allowed | **Forbidden** | **Forbidden** |
| Host Namespaces (hostNetwork, hostPID, hostIPC) | Allowed | **Forbidden** | **Forbidden** |
| Privileged Containers | Allowed | **Forbidden** | **Forbidden** |
| Capabilities | Unrestricted | Drop `ALL`, allow limited list | Drop `ALL`, only `NET_BIND_SERVICE` |
| HostPath Volumes | Allowed | **Forbidden** | **Forbidden** |
| Host Ports | Allowed | Restricted range | **Forbidden** |
| AppArmor | Unrestricted | Unrestricted | `RuntimeDefault` or `Localhost` |
| SELinux | Unrestricted | Unrestricted | Restricted types |
| /proc Mount Type | Unrestricted | Unrestricted | `Default` only |
| Seccomp | Unrestricted | Unrestricted | `RuntimeDefault` or `Localhost` |
| Sysctls | Unrestricted | Limited safe set | Limited safe set |
| runAsNonRoot | Not required | Not required | **Required** |
| runAsUser | Unrestricted | Unrestricted | Must not be 0 |
| allowPrivilegeEscalation | Unrestricted | Unrestricted | **Must be false** |
| readOnlyRootFilesystem | Not required | Not required | Not required (recommended) |

#### Enforcement Modes

Pod Security Standards are enforced at the **namespace level** using labels:

```yaml
# Namespace with Pod Security Standards enforcement
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    # enforce: Reject pods that violate the standard
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30

    # warn: Allow but show a warning
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30

    # audit: Allow but record in audit log
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.30
```

| Mode | Behavior | Impact on Workloads |
|------|----------|-------------------|
| **enforce** | Pods that violate are **rejected** | Workloads cannot be created |
| **warn** | Pods that violate generate a **warning** | Workloads are created, users see warnings |
| **audit** | Violations recorded in **audit log** | Workloads are created, violations logged |

**Best practice:** Start with `warn` and `audit` modes to identify violations, then switch to `enforce`.

```bash
# Apply restricted standard to a namespace
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.30

# Test: Try to create a privileged pod (should be rejected)
kubectl run test --image=nginx -n production --overrides='{
  "spec": {
    "containers": [{
      "name": "test",
      "image": "nginx",
      "securityContext": {"privileged": true}
    }]
  }
}'
# Error: pods "test" is forbidden: violates PodSecurity "restricted:v1.30"
```

### Pod-Level vs Container-Level Security Context

Understanding the precedence is important for the exam:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: context-precedence
spec:
  # Pod-level: applies to ALL containers as defaults
  securityContext:
    runAsUser: 1000           # Default for all containers
    runAsGroup: 3000          # Default for all containers
    fsGroup: 2000             # Applies to volumes (pod-level only)
    runAsNonRoot: true        # Default for all containers
    seccompProfile:
      type: RuntimeDefault    # Default for all containers
    supplementalGroups:       # Pod-level only
    - 4000

  containers:
  - name: app1
    image: app1:1.0
    # No container-level securityContext
    # Inherits: runAsUser=1000, runAsGroup=3000, runAsNonRoot=true

  - name: app2
    image: app2:1.0
    securityContext:
      runAsUser: 2000         # OVERRIDES pod-level runAsUser (now 2000)
      # Still inherits: runAsGroup=3000, runAsNonRoot=true from pod-level
```

**Fields available only at the pod level:**

- `fsGroup`
- `supplementalGroups`
- `sysctls`

**Fields available only at the container level:**

- `allowPrivilegeEscalation`
- `capabilities`
- `privileged`
- `readOnlyRootFilesystem`
- `appArmorProfile` (in v1.30)

**Fields available at both levels** (container overrides pod):

- `runAsUser`
- `runAsGroup`
- `runAsNonRoot`
- `seccompProfile`
- `seLinuxOptions`

## Practice Example

**Scenario:** Create a hardened pod that follows the Restricted Pod Security Standard.

```yaml
# fully-hardened-pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: hardened-app
  namespace: production
  labels:
    app: hardened-app
spec:
  # Pod-level security context
  securityContext:
    runAsNonRoot: true
    runAsUser: 10000
    runAsGroup: 10000
    fsGroup: 10000
    seccompProfile:
      type: RuntimeDefault

  # Disable service account token auto-mount (if not needed)
  automountServiceAccountToken: false

  containers:
  - name: app
    image: myapp:1.0
    # Container-level security context
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
      # Only add NET_BIND_SERVICE if you need to bind to ports < 1024
      # capabilities:
      #   add:
      #   - NET_BIND_SERVICE

    # Resource limits (prevent resource abuse)
    resources:
      limits:
        cpu: "500m"
        memory: "256Mi"
      requests:
        cpu: "100m"
        memory: "128Mi"

    # Writable directories via volumes
    volumeMounts:
    - name: tmp
      mountPath: /tmp
    - name: cache
      mountPath: /var/cache

  volumes:
  - name: tmp
    emptyDir:
      sizeLimit: 100Mi
  - name: cache
    emptyDir:
      sizeLimit: 200Mi
```

```bash
# Verify the pod meets the Restricted standard
kubectl apply --dry-run=server -f fully-hardened-pod.yaml -n production
# If namespace has enforce=restricted, this should succeed

# Check the running security context
kubectl get pod hardened-app -n production -o jsonpath='{.spec.securityContext}'
kubectl exec hardened-app -n production -- id
# Expected: uid=10000 gid=10000 groups=10000

# Verify read-only filesystem
kubectl exec hardened-app -n production -- touch /test-file
# Expected: touch: cannot touch '/test-file': Read-only file system

# Verify non-root
kubectl exec hardened-app -n production -- whoami
# Expected: non-root user (not "root")
```

## Key Points to Remember

- **securityContext** can be set at the pod level (defaults for all containers) and container level (overrides pod-level).
- **`runAsNonRoot: true`** prevents containers from running as root -- the pod fails to start if the image runs as UID 0.
- **`allowPrivilegeEscalation: false`** blocks setuid/setgid binaries -- always set this to false.
- **`readOnlyRootFilesystem: true`** prevents writes to the container filesystem -- use emptyDir volumes for writable paths.
- **Drop ALL capabilities** and add back only what is needed -- `SYS_ADMIN` and `NET_RAW` are especially dangerous.
- **Pod Security Standards** have three levels: **Privileged** (unrestricted), **Baseline** (prevents known escalations), and **Restricted** (hardening best practices).
- Pod Security Standards are enforced via **namespace labels** with three modes: **enforce** (reject), **warn** (warning), and **audit** (log).

## Study Resources

- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Configure a Security Context for a Pod or Container](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
- [Enforce Pod Security Standards with Namespace Labels](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/)
- [Set capabilities for a Container](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-capabilities-for-a-container)

## Hands-On Practice

- [Lab: Pod Security Standards](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
