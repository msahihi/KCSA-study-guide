# Scheduler Security

## Overview

The **kube-scheduler** is the control plane component responsible for assigning pods to nodes. It evaluates scheduling constraints (resource requirements, affinity/anti-affinity, taints/tolerations) and selects the most suitable node for each pending pod. While the scheduler does not directly handle sensitive data like secrets, its security is critical because a compromised scheduler could direct workloads to attacker-controlled nodes, bypass resource isolation, or cause denial of service by misplacing pods.

The scheduler watches the API server for unscheduled pods and makes binding decisions. Securing it involves restricting access to its configuration, authenticating its communication with the API server, and understanding the security implications of custom scheduling.

## Key Topics

### Role of the Scheduler

```
Unscheduled Pod (spec.nodeName is empty)
     |
     v
+--------------------+
| kube-scheduler     |
|                    |
| 1. Filtering       |  Which nodes CAN run this pod?
| 2. Scoring         |  Which node is BEST for this pod?
| 3. Binding         |  Assign pod to the selected node
+--------------------+
     |
     v
Pod bound to Node (spec.nodeName is set via API server)
```

The scheduler:

- **Reads** pod specifications and node information from the API server.
- **Writes** binding decisions back to the API server.
- Does **not** directly interact with nodes, kubelets, or etcd.

### Scheduler Security Considerations

#### Attack Surface

| Threat | Impact | Mitigation |
|--------|--------|------------|
| Compromised scheduler | Pods placed on malicious nodes | Restrict scheduler credentials, audit bindings |
| Unauthorized access to scheduler endpoint | Information disclosure, DoS | Bind to localhost, enable authentication |
| Malicious custom scheduler | Bypass security constraints | Restrict who can specify `schedulerName` |
| Scheduler configuration tampering | Policy bypass | Protect configuration files, use RBAC |

#### Why Scheduler Security Matters

- A compromised scheduler can **direct pods to specific nodes**, potentially nodes with weaker security or those controlled by an attacker.
- Scheduler decisions affect **resource isolation** -- misplacement can lead to noisy-neighbor issues or resource exhaustion.
- The scheduler can be abused for **denial of service** by refusing to schedule critical workloads.

### Securing Scheduler Configuration

```bash
# Secure scheduler startup flags
kube-scheduler \
  --kubeconfig=/etc/kubernetes/scheduler.conf \
  --authentication-kubeconfig=/etc/kubernetes/scheduler.conf \
  --authorization-kubeconfig=/etc/kubernetes/scheduler.conf \
  --bind-address=127.0.0.1 \
  --profiling=false
```

**Key security flags:**

| Flag | Recommended Value | Purpose |
|------|------------------|---------|
| `--kubeconfig` | Path to kubeconfig | Credentials for API server communication |
| `--bind-address` | `127.0.0.1` | Restrict metrics/health endpoint access |
| `--profiling` | `false` | Disable profiling to prevent information leak |
| `--authentication-kubeconfig` | Path to kubeconfig | Authenticate requests to scheduler endpoints |
| `--authorization-kubeconfig` | Path to kubeconfig | Authorize requests to scheduler endpoints |

#### Scheduler Configuration File (v1.30)

```yaml
# /etc/kubernetes/scheduler-config.yaml
apiVersion: kubescheduler.config.k8s.io/v1
kind: KubeSchedulerConfiguration
clientConnection:
  kubeconfig: /etc/kubernetes/scheduler.conf
profiles:
- schedulerName: default-scheduler
  plugins:
    score:
      enabled:
      - name: NodeResourcesFit
        weight: 1
      - name: NodeAffinity
        weight: 2
```

- Protect the scheduler configuration file with **restrictive file permissions**.
- Changes to the scheduler configuration require a **restart** of the scheduler.
- Configuration files should be stored on the control plane node and not exposed via ConfigMaps.

### Scheduler Authentication and Authorization

The scheduler authenticates to the API server using credentials in its kubeconfig:

```yaml
# /etc/kubernetes/scheduler.conf
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: <base64-ca-cert>
    server: https://api-server:6443
  name: kubernetes
contexts:
- context:
    cluster: kubernetes
    user: system:kube-scheduler
  name: system:kube-scheduler@kubernetes
current-context: system:kube-scheduler@kubernetes
users:
- name: system:kube-scheduler
  user:
    client-certificate-data: <base64-client-cert>
    client-key-data: <base64-client-key>
```

- The scheduler authenticates as `system:kube-scheduler`.
- This identity is bound to the `system:kube-scheduler` **ClusterRole**, which grants the minimum permissions needed:
  - Read pods, nodes, PersistentVolumes, PersistentVolumeClaims
  - Create `Binding` objects (to assign pods to nodes)
  - Update pod status
  - Create events

```bash
# Inspect the scheduler's ClusterRole
kubectl get clusterrole system:kube-scheduler -o yaml
```

```bash
# Verify the ClusterRoleBinding
kubectl get clusterrolebinding system:kube-scheduler -o yaml
```

#### Securing the Scheduler's Own Endpoints

The scheduler exposes health and metrics endpoints:

| Endpoint | Port | Purpose |
|----------|------|---------|
| `/healthz` | 10259 (HTTPS) | Health check |
| `/metrics` | 10259 (HTTPS) | Prometheus metrics |

```bash
# Verify the scheduler is bound to localhost
ss -tlnp | grep 10259
# Should show 127.0.0.1:10259, NOT 0.0.0.0:10259
```

### Custom Schedulers Security Implications

Kubernetes allows multiple schedulers to run simultaneously. Pods can specify which scheduler to use via the `schedulerName` field.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: custom-scheduled-pod
spec:
  schedulerName: my-custom-scheduler   # Use a custom scheduler
  containers:
  - name: app
    image: nginx:1.27
```

#### Security Risks of Custom Schedulers

1. **Bypass built-in scheduling constraints** -- A custom scheduler may ignore taints, tolerations, or affinity rules.
2. **Privilege escalation** -- A custom scheduler that runs with elevated permissions can place pods on any node.
3. **Node targeting** -- Malicious schedulers can force pods onto specific nodes for data exfiltration.
4. **Resource abuse** -- Custom schedulers may ignore resource quotas and limits during placement decisions.

#### Mitigations for Custom Scheduler Risks

```yaml
# Use RBAC to restrict who can set schedulerName
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: restrict-scheduler-selection
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["create", "update"]
  # Use admission webhooks to enforce schedulerName restrictions
```

- Use **ValidatingAdmissionWebhooks** to restrict which users/namespaces can use custom schedulers.
- **Audit** pod creation events to detect use of non-default schedulers.
- Run custom schedulers with **minimal RBAC permissions**.
- Deploy custom schedulers in a **dedicated namespace** with strict RBAC controls.

```yaml
# Admission webhook to validate schedulerName
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: validate-scheduler-name
webhooks:
- name: validate-scheduler.example.com
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    operations: ["CREATE"]
    resources: ["pods"]
  clientConfig:
    service:
      name: scheduler-validator
      namespace: kube-system
      path: "/validate"
  admissionReviewVersions: ["v1"]
  sideEffects: None
  failurePolicy: Fail
```

## Practice Example

**Scenario:** Verify and harden the scheduler configuration on a kubeadm cluster.

```bash
# Step 1: Check the scheduler pod configuration
cat /etc/kubernetes/manifests/kube-scheduler.yaml
```

```yaml
# Step 2: Verify the scheduler manifest includes hardening flags
apiVersion: v1
kind: Pod
metadata:
  name: kube-scheduler
  namespace: kube-system
  labels:
    component: kube-scheduler
    tier: control-plane
spec:
  containers:
  - command:
    - kube-scheduler
    - --authentication-kubeconfig=/etc/kubernetes/scheduler.conf
    - --authorization-kubeconfig=/etc/kubernetes/scheduler.conf
    - --bind-address=127.0.0.1
    - --kubeconfig=/etc/kubernetes/scheduler.conf
    - --profiling=false
    image: registry.k8s.io/kube-scheduler:v1.30.0
    livenessProbe:
      httpGet:
        host: 127.0.0.1
        path: /healthz
        port: 10259
        scheme: HTTPS
```

```bash
# Step 3: Verify kubeconfig file permissions
ls -la /etc/kubernetes/scheduler.conf
# Expected: -rw------- 1 root root

# Step 4: Check for any pods using custom schedulers
kubectl get pods -A -o jsonpath='{range .items[?(@.spec.schedulerName!="default-scheduler")]}{.metadata.namespace}/{.metadata.name}: {.spec.schedulerName}{"\n"}{end}'

# Step 5: Check the scheduler's RBAC bindings
kubectl get clusterrolebinding system:kube-scheduler -o yaml
```

## Key Points to Remember

- The scheduler assigns pods to nodes -- a compromised scheduler can direct workloads to **malicious or unintended nodes**.
- The scheduler authenticates as `system:kube-scheduler` and should have **least-privilege RBAC** permissions.
- **Bind the scheduler to localhost** (`--bind-address=127.0.0.1`) and **disable profiling** (`--profiling=false`).
- Protect the scheduler **kubeconfig** file with restrictive permissions (mode `600`).
- **Custom schedulers** pose security risks -- they can bypass built-in scheduling constraints and should be restricted via admission webhooks.
- The scheduler does not directly access etcd -- it communicates **only** through the API server.
- Monitor and **audit** pod scheduling events for anomalies, especially pods using non-default schedulers.

## Study Resources

- [Kubernetes Scheduler](https://kubernetes.io/docs/concepts/scheduling-eviction/kube-scheduler/)
- [Scheduler Configuration](https://kubernetes.io/docs/reference/scheduling/config/)
- [kube-scheduler Reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-scheduler/)
- [Configure Multiple Schedulers](https://kubernetes.io/docs/tasks/extend-kubernetes/configure-multiple-schedulers/)

## Hands-On Practice

- [Lab: API Server Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
