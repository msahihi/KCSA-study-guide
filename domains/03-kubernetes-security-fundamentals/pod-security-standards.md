# Pod Security Standards

## Overview

Pod Security Standards (PSS) define three progressively restrictive security profiles -- **Privileged**, **Baseline**, and **Restricted** -- that specify which security-sensitive fields are allowed in a Pod specification. They replaced the deprecated PodSecurityPolicy (PSP) as the recommended way to enforce pod-level security constraints. PSS provides a standardized, vendor-neutral framework that the built-in Pod Security Admission controller and third-party tools can enforce.

## Key Topics

### The Three Pod Security Standards Levels

Kubernetes defines exactly three levels. Each level builds upon the previous one with additional restrictions:

| Level | Purpose | Target Workloads |
|-------|---------|-----------------|
| **Privileged** | Unrestricted policy; allows everything | System-level workloads (CNI, storage drivers, logging agents) |
| **Baseline** | Minimally restrictive; prevents known privilege escalations | Non-critical application workloads |
| **Restricted** | Heavily restricted; follows pod hardening best practices | Security-critical or untrusted workloads |

### Privileged Level

The **Privileged** level is intentionally open and provides no restrictions at all. It is equivalent to having no Pod Security enforcement.

- Allows all fields and values
- Used for system-level workloads that genuinely require elevated privileges
- Examples: CNI plugins (Calico, Cilium), storage drivers (CSI), log collectors that need host access

```yaml
# A privileged pod -- allowed under the Privileged level only
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  hostNetwork: true
  hostPID: true
  hostIPC: true
  containers:
    - name: privileged-container
      image: ubuntu:22.04
      securityContext:
        privileged: true
        runAsUser: 0
```

### Baseline Level

The **Baseline** level prevents known privilege escalations while still being easy to adopt. It targets the most common containerized workloads without requiring significant changes.

**Fields restricted at Baseline level:**

| Field / Control | Restriction |
|----------------|-------------|
| `spec.hostNetwork` | Must be `false` or unset |
| `spec.hostPID` | Must be `false` or unset |
| `spec.hostIPC` | Must be `false` or unset |
| `spec.containers[*].securityContext.privileged` | Must be `false` or unset |
| `spec.containers[*].securityContext.capabilities.add` | Only allows: `AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `MKNOD`, `NET_BIND_SERVICE`, `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`, `SYS_CHROOT` |
| `spec.containers[*].ports[*].hostPort` | Must be `0` or undefined |
| `spec.volumes[*]` | Disallows `hostPath` volumes (plus other restricted types) |
| `spec.containers[*].securityContext.procMount` | Must be `Default` or unset |
| `spec.containers[*].securityContext.seLinuxOptions.type` | Only allows: `container_t`, `container_init_t`, `container_kvm_t` |
| `spec.containers[*].securityContext.seccompProfile.type` | Cannot be `Unconfined` (when set) |
| `spec.containers[*].securityContext.windowsOptions.hostProcess` | Must be `false` or unset |
| `spec.containers[*].securityContext.appArmorProfile.type` | Cannot be explicitly set to a disallowed value |

```yaml
# A pod that passes the Baseline level
apiVersion: v1
kind: Pod
metadata:
  name: baseline-pod
spec:
  containers:
    - name: app
      image: nginx:1.27
      ports:
        - containerPort: 8080
      securityContext:
        privileged: false
        capabilities:
          add: ["NET_BIND_SERVICE"]
```

### Restricted Level

The **Restricted** level enforces current pod hardening best practices at the expense of some compatibility. It is the most stringent level.

**Additional restrictions beyond Baseline:**

| Field / Control | Restriction |
|----------------|-------------|
| `spec.volumes[*]` | Only allows: `configMap`, `csi`, `downwardAPI`, `emptyDir`, `ephemeral`, `persistentVolumeClaim`, `projected`, `secret` |
| `spec.containers[*].securityContext.allowPrivilegeEscalation` | Must be `false` |
| `spec.containers[*].securityContext.runAsNonRoot` | Must be `true` |
| `spec.containers[*].securityContext.runAsUser` | Must not be `0` |
| `spec.containers[*].securityContext.capabilities.drop` | Must include `ALL` |
| `spec.containers[*].securityContext.capabilities.add` | Only allows: `NET_BIND_SERVICE` |
| `spec.containers[*].securityContext.seccompProfile.type` | Must be `RuntimeDefault` or `Localhost` |

```yaml
# A pod that passes the Restricted level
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
      image: nginx:1.27
      ports:
        - containerPort: 8080
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
          add:
            - NET_BIND_SERVICE
```

### Comparison Table: All Three Levels

| Control | Privileged | Baseline | Restricted |
|---------|-----------|----------|------------|
| hostNetwork | Allowed | **Blocked** | **Blocked** |
| hostPID | Allowed | **Blocked** | **Blocked** |
| hostIPC | Allowed | **Blocked** | **Blocked** |
| privileged containers | Allowed | **Blocked** | **Blocked** |
| Capabilities (add) | Any | Limited set | Only `NET_BIND_SERVICE` |
| Capabilities (drop ALL) | Not required | Not required | **Required** |
| HostPort | Allowed | **Blocked** | **Blocked** |
| hostPath volumes | Allowed | **Blocked** | **Blocked** |
| Volume types | Any | Most types | **Restricted set only** |
| Privilege escalation | Allowed | Allowed | **Must be false** |
| runAsNonRoot | Not required | Not required | **Required** |
| runAsUser != 0 | Not required | Not required | **Required** |
| Seccomp profile | Any | Cannot be `Unconfined` | **Must be set** (`RuntimeDefault`/`Localhost`) |
| procMount | Any | Default only | Default only |
| AppArmor | Any | Not explicitly disallowed | Not explicitly disallowed |

### Migration Strategy

When adopting Pod Security Standards in an existing cluster:

1. **Audit first** -- Use `warn` and `audit` modes before `enforce` to discover violations without breaking workloads
2. **Start with Baseline** -- Most workloads should pass Baseline with minimal or no changes
3. **Namespace by namespace** -- Apply standards incrementally per namespace rather than cluster-wide all at once
4. **Identify privileged workloads** -- System workloads (kube-system) typically need the Privileged level
5. **Progress to Restricted** -- After Baseline is stable, move security-sensitive namespaces to Restricted
6. **Update container images** -- Ensure images can run as non-root and without privilege escalation for Restricted

```bash
# Check which pods in a namespace would violate a given level
kubectl label --dry-run=server --overwrite ns my-namespace \
  pod-security.kubernetes.io/enforce=restricted

# List all namespaces and their current PSS labels
kubectl get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.labels}{"\n"}{end}'
```

## Practice Example

**Scenario:** You are tasked with deploying a web application that must meet the Restricted Pod Security Standard. The application runs on port 8080 and needs to read configuration from a ConfigMap and secrets from a Secret volume.

```yaml
# configmap.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: webapp-config
  namespace: production
data:
  APP_ENV: "production"
  LOG_LEVEL: "info"
---
# secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: webapp-secrets
  namespace: production
type: Opaque
data:
  DB_PASSWORD: cGFzc3dvcmQxMjM=  # base64 encoded
---
# deployment.yaml -- passes Restricted level
apiVersion: apps/v1
kind: Deployment
metadata:
  name: webapp
  namespace: production
spec:
  replicas: 3
  selector:
    matchLabels:
      app: webapp
  template:
    metadata:
      labels:
        app: webapp
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10000
        runAsGroup: 10000
        fsGroup: 10000
        seccompProfile:
          type: RuntimeDefault
      automountServiceAccountToken: false
      containers:
        - name: webapp
          image: myregistry/webapp:1.4.2
          ports:
            - containerPort: 8080
              protocol: TCP
          envFrom:
            - configMapRef:
                name: webapp-config
          volumeMounts:
            - name: secrets-vol
              mountPath: /etc/secrets
              readOnly: true
            - name: tmp
              mountPath: /tmp
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            limits:
              memory: "256Mi"
              cpu: "500m"
            requests:
              memory: "128Mi"
              cpu: "250m"
      volumes:
        - name: secrets-vol
          secret:
            secretName: webapp-secrets
        - name: tmp
          emptyDir: {}
```

**Key points in the manifest above:**

- `runAsNonRoot: true` and `runAsUser: 10000` -- runs as non-root (Restricted requirement)
- `allowPrivilegeEscalation: false` -- prevents gaining extra privileges (Restricted requirement)
- `capabilities.drop: ["ALL"]` -- drops all capabilities (Restricted requirement)
- `seccompProfile.type: RuntimeDefault` -- sets seccomp profile (Restricted requirement)
- Only uses allowed volume types: `secret` and `emptyDir` (Restricted requirement)
- `readOnlyRootFilesystem: true` -- best practice (not strictly required by PSS but recommended)
- `automountServiceAccountToken: false` -- prevents unnecessary token mounting

## Key Points to Remember

1. **Three levels only** -- Privileged (unrestricted), Baseline (prevents known escalations), and Restricted (hardened best practices). There are no custom levels in the standard.

2. **Baseline is the minimum** for application workloads -- it blocks `hostNetwork`, `hostPID`, `hostIPC`, `privileged` containers, and `hostPath` volumes.

3. **Restricted requires explicit settings** -- you must actively set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and a seccomp profile. Omitting these fields causes violations.

4. **PSS defines the policy, PSA enforces it** -- Pod Security Standards are the specification; the Pod Security Admission controller (or third-party tools) performs the actual enforcement.

5. **Volume restrictions differ significantly** -- Baseline blocks `hostPath`; Restricted allows only eight safe volume types (`configMap`, `csi`, `downwardAPI`, `emptyDir`, `ephemeral`, `persistentVolumeClaim`, `projected`, `secret`).

6. **System namespaces typically need Privileged** -- `kube-system`, `kube-public`, and CNI/CSI namespaces often require the Privileged level for their system-level workloads.

7. **Pod Security Standards replaced PodSecurityPolicy (PSP)** -- PSP was removed in Kubernetes v1.25. PSS with PSA is the built-in replacement.

## Study Resources

- [Pod Security Standards - Official Documentation](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Migrate from PodSecurityPolicy to Pod Security Admission](https://kubernetes.io/docs/tasks/configure-pod-container/migrate-from-psp/)
- [Security Context for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
- [Configure a Security Context](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.30/#securitycontext-v1-core)

## Hands-On Practice

Practice exercises for Pod Security Standards are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
