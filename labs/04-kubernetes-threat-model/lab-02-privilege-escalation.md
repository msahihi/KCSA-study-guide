# Lab 4.2: Privilege Escalation in Kubernetes

## Objectives

By the end of this lab you will be able to:

- Demonstrate the risks of running privileged containers
- Test host namespace access through hostPID and hostNetwork
- Exploit ServiceAccount token abuse to escalate privileges
- Apply Pod Security Standards to prevent privilege escalation paths

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- Familiarity with Kubernetes pod specifications
- Completion of Lab 4.1 (recommended)

## Estimated Time

**45 minutes**

---

## Part 1: Set Up the Lab Environment

### Step 1 -- Create a kind cluster

```bash
cat <<'EOF' > /tmp/privesc-cluster.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: privesc-lab
nodes:
  - role: control-plane
  - role: worker
EOF

kind create cluster --config /tmp/privesc-cluster.yaml
```

**Expected output:**

```
Creating cluster "privesc-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-privesc-lab"
```

### Step 2 -- Create test namespaces

```bash
# Create namespaces for different exercises
kubectl create namespace privesc-demo
kubectl create namespace restricted-ns

# Verify
kubectl get namespaces privesc-demo restricted-ns
```

**Expected output:**

```
NAME            STATUS   AGE
privesc-demo    Active   5s
restricted-ns   Active   5s
```

---

## Part 2: Privileged Container Risks

A privileged container runs with nearly all the capabilities of the host's root user. This is one of the most dangerous misconfigurations in Kubernetes.

### Exercise 2.1 -- Create a privileged pod and demonstrate host access

```bash
# Create a privileged pod
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
  labels:
    exercise: privileged
spec:
  containers:
    - name: privileged
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        privileged: true
EOF

# Wait for the pod to be running
kubectl -n privesc-demo wait --for=condition=Ready pod/privileged-pod --timeout=60s
```

**Expected output:**

```
pod/privileged-pod condition met
```

Now demonstrate what a privileged container can do.

```bash
# List host devices from inside the privileged container
kubectl -n privesc-demo exec privileged-pod -- ls /dev | head -20
```

**Expected output:**

```
autofs
bsg
btrfs-control
console
core
cpu_dma_latency
cuse
fd
full
fuse
kmsg
loop-control
loop0
loop1
loop2
loop3
mapper
mqueue
net
null
```

```bash
# Access host filesystem by mounting the host's root filesystem
kubectl -n privesc-demo exec privileged-pod -- mount | grep "ext4" | head -5
```

```bash
# Read the host's /etc/hostname
kubectl -n privesc-demo exec privileged-pod -- cat /etc/hostname
```

**Expected output:**

```
privesc-lab-worker
```

```bash
# List host processes (because privileged containers can see the full /proc)
kubectl -n privesc-demo exec privileged-pod -- ls /proc | head -20
```

```bash
# Check capabilities -- privileged container has ALL capabilities
kubectl -n privesc-demo exec privileged-pod -- cat /proc/1/status | grep -i cap
```

**Expected output:**

```
CapInh: 0000003fffffffff
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

> Note: `0000003fffffffff` represents ALL Linux capabilities enabled.

### Exercise 2.2 -- Compare with a non-privileged container

```bash
# Create a non-privileged pod
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: unprivileged-pod
  labels:
    exercise: unprivileged
spec:
  containers:
    - name: unprivileged
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        privileged: false
        runAsNonRoot: true
        runAsUser: 1000
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
EOF

kubectl -n privesc-demo wait --for=condition=Ready pod/unprivileged-pod --timeout=60s
```

```bash
# Compare capabilities
kubectl -n privesc-demo exec unprivileged-pod -- cat /proc/1/status | grep -i cap
```

**Expected output:**

```
CapInh: 0000000000000000
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 0000000000000000
CapAmb: 0000000000000000
```

> Note: `0000000000000000` means NO capabilities -- this is the hardened state.

```bash
# Try to access /dev -- far fewer devices available
kubectl -n privesc-demo exec unprivileged-pod -- ls /dev
```

**Expected output:**

```
fd
full
null
ptmx
pts
random
stderr
stdin
stdout
tty
urandom
zero
```

```bash
# Try to read host information -- this will fail
kubectl -n privesc-demo exec unprivileged-pod -- mount
```

### Question 2.1

> Compare the capabilities between the privileged and unprivileged pods. What specific Linux capabilities give the privileged container access to the host? Research at least three dangerous capabilities (e.g., CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_SYS_PTRACE) and explain what each allows.

---

## Part 3: Host Namespace Access

Kubernetes pods can be configured to share the host's PID, network, and IPC namespaces. This breaks container isolation.

### Exercise 3.1 -- Demonstrate hostPID access

```bash
# Create a pod with hostPID enabled
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: hostpid-pod
  labels:
    exercise: hostpid
spec:
  hostPID: true
  containers:
    - name: hostpid
      image: busybox:1.36
      command: ["sleep", "3600"]
EOF

kubectl -n privesc-demo wait --for=condition=Ready pod/hostpid-pod --timeout=60s
```

```bash
# List host processes from inside the container
kubectl -n privesc-demo exec hostpid-pod -- ps aux | head -20
```

**Expected output:**

```
PID   USER     TIME  COMMAND
    1 root      0:02 /sbin/init
   45 root      0:00 /lib/systemd/systemd-journald
   73 root      0:01 /usr/local/bin/containerd
  119 root      0:00 /usr/local/bin/containerd-shim-runc-v2 -namespace k8s.io ...
  147 root      0:05 /usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/...
  203 root      0:00 /usr/local/bin/containerd-shim-runc-v2 -namespace k8s.io ...
  232 root      0:01 /usr/bin/kube-proxy --config=/var/lib/kube-proxy/config.conf
  ...
```

> With hostPID, the container can see ALL processes on the host, including kubelet and other system services.

```bash
# Try to read kubelet process environment variables (shows sensitive data)
kubectl -n privesc-demo exec hostpid-pod -- cat /proc/1/cmdline | tr '\0' ' '
```

### Exercise 3.2 -- Demonstrate hostNetwork access

```bash
# Create a pod with hostNetwork enabled
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: hostnet-pod
  labels:
    exercise: hostnet
spec:
  hostNetwork: true
  containers:
    - name: hostnet
      image: busybox:1.36
      command: ["sleep", "3600"]
EOF

kubectl -n privesc-demo wait --for=condition=Ready pod/hostnet-pod --timeout=60s
```

```bash
# Show the network interfaces -- these are the HOST interfaces, not container interfaces
kubectl -n privesc-demo exec hostnet-pod -- ifconfig | head -30
```

**Expected output (shows host interfaces):**

```
eth0      Link encap:Ethernet  HWaddr 02:42:AC:12:00:02
          inet addr:172.18.0.2  Bcast:172.18.255.255  Mask:255.255.0.0
          inet6 addr: fc00:f853:ccd:e793::2/64 Scope:Global
          ...

lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
          ...

veth...   Link encap:Ethernet  HWaddr ...
          ...
```

```bash
# With hostNetwork, the pod can access services bound to localhost on the host
# This includes the kubelet API at port 10250
kubectl -n privesc-demo exec hostnet-pod -- wget -q -O- --no-check-certificate https://localhost:10250/pods 2>&1 | head -5
```

```bash
# Compare with a normal pod's network view
kubectl -n privesc-demo exec unprivileged-pod -- ifconfig 2>/dev/null || \
kubectl -n privesc-demo exec unprivileged-pod -- ip addr 2>/dev/null || \
echo "Network tools not available in minimal container"
```

### Exercise 3.3 -- Test combined host namespace access

```bash
# Create a pod with multiple host namespaces (worst case scenario)
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: full-host-access
  labels:
    exercise: fullhost
spec:
  hostPID: true
  hostNetwork: true
  hostIPC: true
  containers:
    - name: fullhost
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        privileged: true
EOF

kubectl -n privesc-demo wait --for=condition=Ready pod/full-host-access --timeout=60s
```

```bash
# This pod effectively IS the host. Demonstrate by reading host's kubelet config
kubectl -n privesc-demo exec full-host-access -- cat /etc/kubernetes/kubelet.conf 2>/dev/null | head -10
```

```bash
# List all containers on the host via /proc
kubectl -n privesc-demo exec full-host-access -- ls /proc | grep -E '^[0-9]+$' | wc -l
```

### Question 3.1

> Why is the combination of hostPID + hostNetwork + privileged so dangerous? Describe a specific attack scenario where an attacker uses these three capabilities together to compromise the cluster.

---

## Part 4: ServiceAccount Token Abuse

Every pod in Kubernetes gets a ServiceAccount token mounted by default. If an attacker gains access to a pod, they can use this token to interact with the Kubernetes API.

### Exercise 4.1 -- Examine default ServiceAccount tokens

```bash
# Create a pod with default settings (token auto-mounted)
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: sa-abuse-pod
  labels:
    exercise: sa-abuse
spec:
  containers:
    - name: kubectl
      image: bitnami/kubectl:1.30
      command: ["sleep", "3600"]
EOF

kubectl -n privesc-demo wait --for=condition=Ready pod/sa-abuse-pod --timeout=90s
```

```bash
# Check if the ServiceAccount token is mounted
kubectl -n privesc-demo exec sa-abuse-pod -- ls -la /var/run/secrets/kubernetes.io/serviceaccount/
```

**Expected output:**

```
total 4
drwxrwxrwt 3 root root 140 ... .
drwxr-xr-x 3 root root  60 ... ..
lrwxrwxrwx 1 root root  13 ... ca.crt -> ..data/ca.crt
lrwxrwxrwx 1 root root  16 ... namespace -> ..data/namespace
lrwxrwxrwx 1 root root  12 ... token -> ..data/token
```

```bash
# Read the token
kubectl -n privesc-demo exec sa-abuse-pod -- cat /var/run/secrets/kubernetes.io/serviceaccount/token
```

This outputs a JWT token that can be used to authenticate to the API server.

```bash
# Use the token to query the API server from inside the pod
kubectl -n privesc-demo exec sa-abuse-pod -- kubectl auth can-i --list 2>/dev/null | head -20
```

**Expected output (default ServiceAccount has limited permissions):**

```
Resources                                       Non-Resource URLs   Resource Names   Verbs
selfsubjectaccessreviews.authorization.k8s.io   []                  []               [create]
selfsubjectrulesreviews.authorization.k8s.io    []                  []               [create]
                                                [/api/*]            []               [get]
                                                [/api]              []               [get]
                                                [/apis/*]           []               [get]
                                                [/apis]             []               [get]
                                                [/healthz]          []               [get]
                                                [/healthz]          []               [get]
                                                [/openapi/*]        []               [get]
                                                [/openapi]          []               [get]
                                                [/version/]         []               [get]
                                                [/version]          []               [get]
```

### Exercise 4.2 -- Create an overly permissive ServiceAccount and abuse it

```bash
# Create a ServiceAccount with cluster-admin privileges (bad practice!)
kubectl -n privesc-demo create serviceaccount overprivileged-sa

kubectl create clusterrolebinding overprivileged-binding \
  --clusterrole=cluster-admin \
  --serviceaccount=privesc-demo:overprivileged-sa
```

```bash
# Create a pod using this overprivileged ServiceAccount
kubectl -n privesc-demo apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: overprivileged-pod
  labels:
    exercise: sa-abuse
spec:
  serviceAccountName: overprivileged-sa
  containers:
    - name: kubectl
      image: bitnami/kubectl:1.30
      command: ["sleep", "3600"]
EOF

kubectl -n privesc-demo wait --for=condition=Ready pod/overprivileged-pod --timeout=90s
```

```bash
# Now demonstrate what an attacker could do with this token
# List all secrets in the cluster
kubectl -n privesc-demo exec overprivileged-pod -- kubectl get secrets --all-namespaces
```

**Expected output:**

```
NAMESPACE            NAME                     TYPE                            DATA   AGE
kube-system          bootstrap-token-...      bootstrap.kubernetes.io/token   6      15m
privesc-demo         default-token-...        kubernetes.io/service-account   3      10m
...
```

```bash
# Read secrets from kube-system
kubectl -n privesc-demo exec overprivileged-pod -- kubectl get secrets -n kube-system -o yaml 2>/dev/null | head -30
```

```bash
# Create a pod in any namespace
kubectl -n privesc-demo exec overprivileged-pod -- kubectl run attacker-pod \
  --image=busybox:1.36 -n kube-system --command -- sleep 3600 2>/dev/null

# List nodes
kubectl -n privesc-demo exec overprivileged-pod -- kubectl get nodes

# Delete resources (DO NOT run this -- just to show the risk)
# kubectl -n privesc-demo exec overprivileged-pod -- kubectl delete namespace kube-system
```

```bash
# Check what this ServiceAccount can do
kubectl -n privesc-demo exec overprivileged-pod -- kubectl auth can-i --list | head -20
```

**Expected output:**

```
Resources                                       Non-Resource URLs   Resource Names   Verbs
*.*                                             []                  []               [*]
                                                [*]                 []               [*]
```

> The `*` in all fields means this ServiceAccount can do ANYTHING in the cluster.

### Exercise 4.3 -- Clean up the attack pod in kube-system

```bash
kubectl delete pod attacker-pod -n kube-system --ignore-not-found
```

### Question 4.1

> Explain why binding `cluster-admin` to a ServiceAccount used by application pods is a critical security issue. What is the principle of least privilege, and how should ServiceAccount permissions be configured?

---

## Part 5: Apply Pod Security Standards to Prevent Escalation

Kubernetes Pod Security Standards define three levels: Privileged, Baseline, and Restricted. They are enforced using the built-in Pod Security Admission controller.

### Exercise 5.1 -- Apply the Baseline Pod Security Standard

```bash
# Label the restricted-ns namespace to enforce the Baseline standard
kubectl label namespace restricted-ns \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Verify the labels
kubectl get namespace restricted-ns --show-labels
```

**Expected output:**

```
NAME            STATUS   AGE   LABELS
restricted-ns   Active   10m   kubernetes.io/metadata.name=restricted-ns,pod-security.kubernetes.io/audit=restricted,pod-security.kubernetes.io/enforce=baseline,pod-security.kubernetes.io/warn=restricted
```

### Exercise 5.2 -- Test that privileged pods are blocked

```bash
# Try to create a privileged pod -- this should be REJECTED
kubectl -n restricted-ns apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: should-fail-privileged
spec:
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        privileged: true
EOF
```

**Expected output:**

```
Error from server (Forbidden): error when creating "STDIN": pods "should-fail-privileged" is
forbidden: violates PodSecurity "baseline:latest": privileged (container "test" must not set
securityContext.privileged=true)
```

```bash
# Try to create a pod with hostPID -- this should also be REJECTED
kubectl -n restricted-ns apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: should-fail-hostpid
spec:
  hostPID: true
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
EOF
```

**Expected output:**

```
Error from server (Forbidden): error when creating "STDIN": pods "should-fail-hostpid" is
forbidden: violates PodSecurity "baseline:latest": host namespaces (hostPID=true)
```

```bash
# Try to create a pod with hostNetwork -- REJECTED
kubectl -n restricted-ns apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: should-fail-hostnet
spec:
  hostNetwork: true
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
EOF
```

**Expected output:**

```
Error from server (Forbidden): error when creating "STDIN": pods "should-fail-hostnet" is
forbidden: violates PodSecurity "baseline:latest": host namespaces (hostNetwork=true)
```

### Exercise 5.3 -- Apply the Restricted Pod Security Standard

```bash
# Create a namespace with the Restricted standard enforced
kubectl create namespace fully-restricted
kubectl label namespace fully-restricted \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted
```

```bash
# Try to create a pod without explicit security settings -- REJECTED under restricted
kubectl -n fully-restricted apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: should-fail-no-security
spec:
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
EOF
```

**Expected output:**

```
Error from server (Forbidden): error when creating "STDIN": pods "should-fail-no-security" is
forbidden: violates PodSecurity "restricted:latest": allowPrivilegeEscalation != false
(container "test" must set securityContext.allowPrivilegeEscalation=false), unrestricted
capabilities (container "test" must set securityContext.capabilities.drop=["ALL"]),
runAsNonRoot != true (pod or container "test" must set securityContext.runAsNonRoot=true),
seccompProfile (pod or container "test" must set securityContext.seccompProfile.type to
"RuntimeDefault" or "Localhost")
```

```bash
# Create a pod that complies with the Restricted standard
kubectl -n fully-restricted apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        readOnlyRootFilesystem: true
EOF

kubectl -n fully-restricted wait --for=condition=Ready pod/compliant-pod --timeout=60s
```

**Expected output:**

```
pod/compliant-pod condition met
```

```bash
# Verify the compliant pod is running with all restrictions
kubectl -n fully-restricted get pod compliant-pod -o jsonpath='{.spec.containers[0].securityContext}' | python3 -m json.tool
```

**Expected output:**

```json
{
    "allowPrivilegeEscalation": false,
    "capabilities": {
        "drop": [
            "ALL"
        ]
    },
    "readOnlyRootFilesystem": true
}
```

### Exercise 5.4 -- Prevent ServiceAccount token abuse

```bash
# Create a pod with automountServiceAccountToken disabled
kubectl -n fully-restricted apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: no-sa-token-pod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
EOF

kubectl -n fully-restricted wait --for=condition=Ready pod/no-sa-token-pod --timeout=60s
```

```bash
# Verify that no ServiceAccount token is mounted
kubectl -n fully-restricted exec no-sa-token-pod -- ls /var/run/secrets/kubernetes.io/serviceaccount/ 2>&1
```

**Expected output:**

```
ls: /var/run/secrets/kubernetes.io/serviceaccount/: No such file or directory
```

### Question 5.1

> Compare the three Pod Security Standard levels (Privileged, Baseline, Restricted). For each level, list:
>
> 1. What it allows
> 2. What it blocks
> 3. When it should be used
>
> Which level should be the default for production workloads?

---

## Challenge Exercise

### Identify and Fix Privilege Escalation Paths

The following deployment contains multiple privilege escalation paths. Your task is to identify all of them and create a fixed version.

```bash
# Deploy the insecure application
kubectl create namespace challenge-privesc

kubectl -n challenge-privesc apply -f - <<'EOF'
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-sa
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: challenge-app-binding
subjects:
  - kind: ServiceAccount
    name: app-sa
    namespace: challenge-privesc
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-app
spec:
  replicas: 2
  selector:
    matchLabels:
      app: insecure-app
  template:
    metadata:
      labels:
        app: insecure-app
    spec:
      serviceAccountName: app-sa
      hostPID: true
      hostNetwork: true
      containers:
        - name: app
          image: nginx:1.26
          ports:
            - containerPort: 80
          securityContext:
            privileged: true
          volumeMounts:
            - name: host-root
              mountPath: /host
      volumes:
        - name: host-root
          hostPath:
            path: /
EOF
```

Your tasks:

1. List every privilege escalation path in this deployment.
2. Explain the risk of each one.
3. Create a hardened version that removes all escalation paths.
4. Apply Pod Security Standards to the namespace to prevent future misconfigurations.
5. Verify that the hardened deployment runs successfully.

<details>
<summary>Hint</summary>

Look for these privilege escalation paths:

1. `privileged: true` on the container
2. `hostPID: true` on the pod spec
3. `hostNetwork: true` on the pod spec
4. `hostPath` volume mounting the entire host root filesystem
5. ServiceAccount bound to `cluster-admin` ClusterRole
6. Missing `runAsNonRoot` security context
7. Missing `allowPrivilegeEscalation: false`
8. Missing `capabilities.drop: ["ALL"]`
9. Missing resource limits
10. No `seccompProfile` defined

</details>

<details>
<summary>Solution</summary>

**Identified privilege escalation paths:**

| # | Path | Risk |
|---|------|------|
| 1 | `privileged: true` | Container has full host access, can escape to host |
| 2 | `hostPID: true` | Can see and potentially manipulate host processes |
| 3 | `hostNetwork: true` | Can access host network stack, sniff traffic, access localhost services |
| 4 | `hostPath: /` | Full read/write access to the host filesystem |
| 5 | `cluster-admin` binding | ServiceAccount can perform any action in the cluster |
| 6 | No `runAsNonRoot` | Container runs as root by default |
| 7 | No `allowPrivilegeEscalation: false` | Processes can gain more privileges than parent |
| 8 | No `capabilities.drop` | Container retains default Linux capabilities |
| 9 | No resource limits | Container can consume all node resources (DoS) |
| 10 | No `seccompProfile` | No syscall filtering applied |

**Hardened version:**

```bash
# First, clean up the insecure resources
kubectl -n challenge-privesc delete deployment insecure-app
kubectl delete clusterrolebinding challenge-app-binding

# Create a minimal RBAC role
kubectl -n challenge-privesc apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-minimal-role
  namespace: challenge-privesc
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-minimal-binding
  namespace: challenge-privesc
subjects:
  - kind: ServiceAccount
    name: app-sa
    namespace: challenge-privesc
roleRef:
  kind: Role
  name: app-minimal-role
  apiGroup: rbac.authorization.k8s.io
EOF

# Deploy the hardened version
kubectl -n challenge-privesc apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: secure-app
spec:
  replicas: 2
  selector:
    matchLabels:
      app: secure-app
  template:
    metadata:
      labels:
        app: secure-app
    spec:
      serviceAccountName: app-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 101
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: nginx:1.26-alpine
          ports:
            - containerPort: 8080
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 100m
              memory: 64Mi
            limits:
              cpu: 200m
              memory: 128Mi
          volumeMounts:
            - name: tmp
              mountPath: /tmp
            - name: cache
              mountPath: /var/cache/nginx
            - name: run
              mountPath: /var/run
      volumes:
        - name: tmp
          emptyDir: {}
        - name: cache
          emptyDir: {}
        - name: run
          emptyDir: {}
EOF

# Apply Pod Security Standards to the namespace
kubectl label namespace challenge-privesc \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted \
  --overwrite

# Verify the deployment
kubectl -n challenge-privesc rollout status deployment/secure-app --timeout=120s
kubectl -n challenge-privesc get pods

# Verify that the old insecure deployment would now be rejected
kubectl -n challenge-privesc apply --dry-run=server -f - <<'TESTEOF'
apiVersion: v1
kind: Pod
metadata:
  name: test-privileged
spec:
  containers:
    - name: test
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        privileged: true
TESTEOF
```

The dry-run should fail with a PodSecurity violation error, confirming the namespace is protected.

</details>

---

## Cleanup

```bash
# Remove the ClusterRoleBinding created during the lab
kubectl delete clusterrolebinding overprivileged-binding --ignore-not-found
kubectl delete clusterrolebinding challenge-app-binding --ignore-not-found

# Delete the kind cluster
kind delete cluster --name privesc-lab
```

**Expected output:**

```
Deleting cluster "privesc-lab" ...
Deleted nodes: ["privesc-lab-control-plane" "privesc-lab-worker"]
```

---

## Summary

In this lab you learned how to:

- **Demonstrate privileged container risks** by showing how a privileged pod can access host devices, filesystems, and processes
- **Test host namespace access** using hostPID, hostNetwork, and hostIPC, and how they break container isolation
- **Exploit ServiceAccount token abuse** to escalate from a compromised pod to cluster-wide access using overprivileged service accounts
- **Apply Pod Security Standards** (Baseline and Restricted) to prevent privilege escalation through namespace-level enforcement

Key takeaways for the KCSA exam:

- **Never use `privileged: true`** unless absolutely necessary (and almost nothing requires it)
- **Avoid hostPID, hostNetwork, hostIPC** -- these break fundamental container isolation
- **Follow least privilege** for ServiceAccount RBAC -- never bind cluster-admin to application service accounts
- **Enforce Pod Security Standards** at the namespace level using labels; Restricted should be the default for production workloads
- **Set `automountServiceAccountToken: false`** on pods that do not need to interact with the Kubernetes API
