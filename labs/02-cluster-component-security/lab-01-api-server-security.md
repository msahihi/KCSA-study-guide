# Lab 01: API Server Security

## Objectives

By the end of this lab, you will be able to:

- Examine and understand API server security-related flags and configuration
- Test anonymous authentication and understand its implications
- Explore admission controllers and their role in cluster security
- Review and configure API server audit logging
- Create a custom audit policy to capture security-relevant events

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- `curl` installed
- Basic understanding of Kubernetes architecture

## Estimated Time

40 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster with Audit Logging

We need a custom kind configuration to mount an audit policy and capture audit logs.

```bash
# Create the audit policy file
mkdir -p /tmp/apiserver-lab

cat <<'EOF' > /tmp/apiserver-lab/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Don't log requests to the following API endpoints
  - level: None
    resources:
    - group: ""
      resources: ["endpoints", "services", "services/status"]

  # Don't log watch requests by the kube-proxy
  - level: None
    users: ["system:kube-proxy"]
    verbs: ["watch"]

  # Don't log health check requests
  - level: None
    nonResourceURLs:
    - "/healthz*"
    - "/readyz*"
    - "/livez*"

  # Log pod changes at RequestResponse level
  - level: RequestResponse
    resources:
    - group: ""
      resources: ["pods", "pods/status"]

  # Log secret access at Metadata level (don't log the secret data)
  - level: Metadata
    resources:
    - group: ""
      resources: ["secrets", "configmaps"]

  # Log all other resources at Request level
  - level: Request
    resources:
    - group: ""
    - group: "apps"
    - group: "batch"

  # Log everything else at Metadata level
  - level: Metadata
    omitStages:
    - RequestReceived
EOF

# Create kind cluster config with audit logging enabled
cat <<'EOF' > /tmp/apiserver-lab/kind-config.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: apiserver-lab
nodes:
- role: control-plane
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
        audit-log-path: /var/log/kubernetes/audit.log
        audit-policy-file: /etc/kubernetes/audit-policy.yaml
        audit-log-maxage: "7"
        audit-log-maxbackup: "3"
        audit-log-maxsize: "100"
      extraVolumes:
      - name: audit-policy
        hostPath: /etc/kubernetes/audit-policy.yaml
        mountPath: /etc/kubernetes/audit-policy.yaml
        readOnly: true
        pathType: File
      - name: audit-logs
        hostPath: /var/log/kubernetes
        mountPath: /var/log/kubernetes
        readOnly: false
        pathType: DirectoryOrCreate
  extraMounts:
  - hostPath: /tmp/apiserver-lab/audit-policy.yaml
    containerPath: /etc/kubernetes/audit-policy.yaml
    readOnly: true
EOF

# Create the cluster
kind create cluster --config /tmp/apiserver-lab/kind-config.yaml --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "apiserver-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
Set kubectl context to "kind-apiserver-lab"
```

### Exercise 1.2: Verify the Cluster

```bash
kubectl cluster-info --context kind-apiserver-lab
kubectl get nodes
```

---

## Part 2: Examining API Server Configuration

### Exercise 2.1: View API Server Flags

The API server runs as a static pod. Its configuration is defined in a pod manifest.

```bash
# View the API server pod manifest
docker exec apiserver-lab-control-plane cat /etc/kubernetes/manifests/kube-apiserver.yaml
```

**Expected Output (abbreviated -- focus on key flags):**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-apiserver
    - --advertise-address=172.18.0.2
    - --allow-privileged=true
    - --authorization-mode=Node,RBAC
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    - --enable-admission-plugins=NodeRestriction
    - --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt
    - --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt
    - --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key
    - --etcd-servers=https://127.0.0.1:2379
    - --kubelet-client-certificate=/etc/kubernetes/pki/apiserver-kubelet-client.crt
    - --kubelet-client-key=/etc/kubernetes/pki/apiserver-kubelet-client.key
    - --secure-port=6443
    - --service-cluster-ip-range=10.96.0.0/16
    - --tls-cert-file=/etc/kubernetes/pki/apiserver.crt
    - --tls-private-key-file=/etc/kubernetes/pki/apiserver-server.key
    - --audit-log-path=/var/log/kubernetes/audit.log
    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml
    ...
```

### Exercise 2.2: Identify Security-Relevant Flags

```bash
# Extract and analyze security-related flags
docker exec apiserver-lab-control-plane cat /etc/kubernetes/manifests/kube-apiserver.yaml | \
  grep -E '^\s+- --(authorization|authentication|enable-admission|anonymous|audit|tls-|client-ca|etcd-|secure-port|insecure)' | \
  sort
```

**Expected Output:**

```
    - --audit-log-maxage=7
    - --audit-log-maxbackup=3
    - --audit-log-maxsize=100
    - --audit-log-path=/var/log/kubernetes/audit.log
    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml
    - --authorization-mode=Node,RBAC
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    - --enable-admission-plugins=NodeRestriction
    - --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt
    - --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt
    - --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key
    - --secure-port=6443
    - --tls-cert-file=/etc/kubernetes/pki/apiserver.crt
    - --tls-private-key-file=/etc/kubernetes/pki/apiserver-server.key
```

### Exercise 2.3: Understand Each Flag

```bash
# Let's examine each important flag category
echo "=== Authorization ==="
echo "authorization-mode=Node,RBAC"
echo "  - Node: allows kubelets to read pods, services, secrets assigned to their node"
echo "  - RBAC: Role-Based Access Control for all other authorization decisions"
echo ""

echo "=== Authentication ==="
echo "client-ca-file: CA used to verify client certificates"
echo "  - Enables mutual TLS authentication"
echo ""

echo "=== Admission Plugins ==="
echo "enable-admission-plugins=NodeRestriction"
echo "  - NodeRestriction: limits what kubelets can modify (only their own node, only pods scheduled to them)"
echo ""

echo "=== TLS ==="
echo "tls-cert-file / tls-private-key-file: API server's own TLS certificate"
echo "secure-port=6443: The port for HTTPS connections"
echo ""

echo "=== Audit ==="
echo "audit-log-path: Where audit logs are written"
echo "audit-policy-file: Policy that defines what gets logged"
```

> **Question:** What would happen if `--authorization-mode` was set to `AlwaysAllow`?
>
> *Hint: Every authenticated (and even unauthenticated) request would be authorized. Any user could perform any action.*

---

## Part 3: Testing Anonymous Authentication

### Exercise 3.1: Check Anonymous Auth Status

```bash
# By default, anonymous authentication is enabled but RBAC restricts what anonymous users can do
# Test what the anonymous user can access
echo "=== Testing anonymous user permissions ==="

kubectl auth can-i list pods --as=system:anonymous
kubectl auth can-i list secrets --as=system:anonymous
kubectl auth can-i list nodes --as=system:anonymous
kubectl auth can-i get pods --as=system:anonymous
kubectl auth can-i create pods --as=system:anonymous
```

**Expected Output:**

```
no
no
no
no
no
```

### Exercise 3.2: Test Anonymous API Access Directly

```bash
# Get the API server address
API_SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
echo "API Server: $API_SERVER"

# Try to access the API server anonymously (without credentials)
# Use --insecure because the kind cluster uses a self-signed cert
curl -sk "${API_SERVER}/api/v1/pods" | python3 -m json.tool | head -20
```

**Expected Output:**

```json
{
    "kind": "Status",
    "apiVersion": "v1",
    "metadata": {},
    "status": "Failure",
    "message": "pods is forbidden: User \"system:anonymous\" cannot list resource \"pods\" in API group \"\" at the cluster scope",
    "reason": "Forbidden",
    "details": {
        "kind": "pods"
    },
    "code": 403
}
```

### Exercise 3.3: Check What Anonymous CAN Access

```bash
# Some endpoints are available to anonymous users by default
echo "=== Testing anonymous access to discovery endpoints ==="

# Health check endpoints are typically available
echo "--- /healthz ---"
curl -sk "${API_SERVER}/healthz"
echo ""

echo "--- /readyz ---"
curl -sk "${API_SERVER}/readyz"
echo ""

echo "--- /version ---"
curl -sk "${API_SERVER}/version" | python3 -m json.tool
```

**Expected Output:**

```
--- /healthz ---
ok
--- /readyz ---
ok
--- /version ---
{
    "major": "1",
    "minor": "30",
    "gitVersion": "v1.30.0",
    ...
}
```

> **Question:** Is exposing `/version` to anonymous users a security concern? Why or why not?
>
> *Hint: Version information can help attackers identify known vulnerabilities for a specific Kubernetes version.*

### Exercise 3.4: Test with a ServiceAccount Token

```bash
# Create a test service account and grant it limited access
kubectl create serviceaccount test-sa
kubectl create role pod-reader --verb=get,list --resource=pods
kubectl create rolebinding test-sa-pod-reader --role=pod-reader --serviceaccount=default:test-sa

# Create a token for the service account
TOKEN=$(kubectl create token test-sa)

# Test with the token
echo "=== Authenticated access with limited ServiceAccount ==="
curl -sk -H "Authorization: Bearer ${TOKEN}" "${API_SERVER}/api/v1/namespaces/default/pods" | python3 -c "
import json, sys
data = json.load(sys.stdin)
if 'items' in data:
    print(f'SUCCESS: Can list pods. Found {len(data[\"items\"])} pods.')
else:
    print(f'DENIED: {data.get(\"message\", \"unknown error\")}')"

# Try to access secrets (should fail)
echo ""
curl -sk -H "Authorization: Bearer ${TOKEN}" "${API_SERVER}/api/v1/namespaces/default/secrets" | python3 -c "
import json, sys
data = json.load(sys.stdin)
if 'items' in data:
    print(f'SUCCESS: Can list secrets. Found {len(data[\"items\"])} secrets.')
else:
    print(f'DENIED: {data.get(\"message\", \"unknown error\")}')"
```

**Expected Output:**

```
=== Authenticated access with limited ServiceAccount ===
SUCCESS: Can list pods. Found 0 pods.

DENIED: secrets is forbidden: User "system:serviceaccount:default:test-sa" cannot list resource "secrets" in API group "" in the namespace "default"
```

---

## Part 4: Exploring Admission Controllers

### Exercise 4.1: List Enabled Admission Controllers

```bash
# Check which admission plugins are enabled
docker exec apiserver-lab-control-plane cat /etc/kubernetes/manifests/kube-apiserver.yaml | \
  grep -A1 enable-admission

echo ""
echo "=== Default admission plugins compiled into the API server ==="
echo "The following are enabled by default in Kubernetes v1.30:"
echo "  - NamespaceLifecycle"
echo "  - LimitRanger"
echo "  - ServiceAccount"
echo "  - TaintNodesByCondition"
echo "  - PodSecurity"
echo "  - Priority"
echo "  - DefaultTolerationSeconds"
echo "  - DefaultStorageClass"
echo "  - StorageObjectInUseProtection"
echo "  - MutatingAdmissionWebhook"
echo "  - ValidatingAdmissionWebhook"
echo "  - ResourceQuota"
echo "  - NodeRestriction (explicitly enabled in our cluster)"
```

### Exercise 4.2: Test the PodSecurity Admission Controller

```bash
# Create a namespace with restricted Pod Security
kubectl create namespace admission-test
kubectl label namespace admission-test \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.30

# Try to create a privileged pod (PodSecurity admission controller will block it)
echo "=== Testing PodSecurity Admission Controller ==="
cat <<'EOF' | kubectl apply -f - 2>&1
apiVersion: v1
kind: Pod
metadata:
  name: privileged-test
  namespace: admission-test
spec:
  containers:
  - name: test
    image: nginx:1.27-alpine
    securityContext:
      privileged: true
EOF
```

**Expected Output:**

```
=== Testing PodSecurity Admission Controller ===
Error from server (Forbidden): error when creating "STDIN": pods "privileged-test" is
forbidden: violates PodSecurity "restricted:v1.30": privileged ...
```

### Exercise 4.3: Test the LimitRanger Admission Controller

```bash
# Create a LimitRange in the test namespace
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: LimitRange
metadata:
  name: default-limits
  namespace: admission-test
spec:
  limits:
  - default:
      cpu: "200m"
      memory: "128Mi"
    defaultRequest:
      cpu: "100m"
      memory: "64Mi"
    type: Container
EOF

# Create a compliant pod WITHOUT specifying resources
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: auto-limits-pod
  namespace: admission-test
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: test
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop:
        - ALL
EOF

# Check the resources that were automatically assigned by the LimitRanger
kubectl get pod auto-limits-pod -n admission-test -o jsonpath='{.spec.containers[0].resources}' | python3 -m json.tool
```

**Expected Output:**

```json
{
    "limits": {
        "cpu": "200m",
        "memory": "128Mi"
    },
    "requests": {
        "cpu": "100m",
        "memory": "64Mi"
    }
}
```

### Exercise 4.4: Test the NamespaceLifecycle Admission Controller

```bash
# Try to create a pod in a non-existent namespace
echo "=== Testing NamespaceLifecycle Admission Controller ==="
kubectl run test --image=nginx:1.27-alpine -n nonexistent-namespace 2>&1
```

**Expected Output:**

```
=== Testing NamespaceLifecycle Admission Controller ===
Error from server (NotFound): namespaces "nonexistent-namespace" not found
```

---

## Part 5: API Server Audit Logs

### Exercise 5.1: Generate Some Audit Events

```bash
# Perform several actions that should generate audit log entries
kubectl create namespace audit-test
kubectl create secret generic test-secret -n audit-test --from-literal=password=secret123
kubectl get secrets -n audit-test
kubectl delete secret test-secret -n audit-test
kubectl run audit-pod --image=nginx:1.27-alpine -n audit-test --restart=Never
kubectl delete pod audit-pod -n audit-test
```

### Exercise 5.2: View Audit Logs

```bash
# View the last 20 audit log entries
docker exec apiserver-lab-control-plane tail -20 /var/log/kubernetes/audit.log | \
  python3 -c "
import json, sys
for line in sys.stdin:
    try:
        entry = json.loads(line.strip())
        verb = entry.get('verb', 'unknown')
        user = entry.get('user', {}).get('username', 'unknown')
        resource = entry.get('objectRef', {}).get('resource', 'unknown')
        name = entry.get('objectRef', {}).get('name', '')
        ns = entry.get('objectRef', {}).get('namespace', '')
        code = entry.get('responseStatus', {}).get('code', '')
        print(f'{verb:10s} {resource:15s} {name:25s} {ns:15s} user={user:30s} code={code}')
    except json.JSONDecodeError:
        pass
"
```

**Expected Output (example):**

```
create     namespaces      audit-test                                user=kubernetes-admin              code=201
create     secrets         test-secret               audit-test     user=kubernetes-admin              code=201
list       secrets                                   audit-test     user=kubernetes-admin              code=200
delete     secrets         test-secret               audit-test     user=kubernetes-admin              code=200
create     pods            audit-pod                 audit-test     user=kubernetes-admin              code=201
delete     pods            audit-pod                 audit-test     user=kubernetes-admin              code=200
```

### Exercise 5.3: Filter Audit Logs for Secrets Access

```bash
# Find all secret-related events in the audit log
echo "=== Secret Access Audit Trail ==="
docker exec apiserver-lab-control-plane cat /var/log/kubernetes/audit.log | \
  python3 -c "
import json, sys
print(f'{\"VERB\":10s} {\"NAME\":25s} {\"NAMESPACE\":15s} {\"USER\":35s} {\"CODE\":5s}')
print('-' * 95)
for line in sys.stdin:
    try:
        entry = json.loads(line.strip())
        resource = entry.get('objectRef', {}).get('resource', '')
        if resource == 'secrets':
            verb = entry.get('verb', '')
            user = entry.get('user', {}).get('username', '')
            name = entry.get('objectRef', {}).get('name', '')
            ns = entry.get('objectRef', {}).get('namespace', '')
            code = str(entry.get('responseStatus', {}).get('code', ''))
            print(f'{verb:10s} {name:25s} {ns:15s} {user:35s} {code:5s}')
    except json.JSONDecodeError:
        pass
"
```

**Expected Output (example):**

```
VERB       NAME                      NAMESPACE       USER                                CODE
-----------------------------------------------------------------------------------------------
create     test-secret               audit-test      kubernetes-admin                    201
list                                 audit-test      kubernetes-admin                    200
delete     test-secret               audit-test      kubernetes-admin                    200
```

### Exercise 5.4: Examine Audit Log Detail Levels

```bash
# Show a full audit log entry for a pod creation
docker exec apiserver-lab-control-plane cat /var/log/kubernetes/audit.log | \
  python3 -c "
import json, sys
for line in sys.stdin:
    try:
        entry = json.loads(line.strip())
        resource = entry.get('objectRef', {}).get('resource', '')
        verb = entry.get('verb', '')
        if resource == 'pods' and verb == 'create':
            print(json.dumps(entry, indent=2))
            break
    except json.JSONDecodeError:
        pass
" | head -40
```

**Expected Output (abbreviated):**

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "RequestResponse",
  "auditID": "abcd-1234-efgh-5678",
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/audit-test/pods",
  "verb": "create",
  "user": {
    "username": "kubernetes-admin",
    "groups": [
      "kubeadm:cluster-admins",
      "system:authenticated"
    ]
  },
  "sourceIPs": [
    "172.18.0.1"
  ],
  "objectRef": {
    "resource": "pods",
    "namespace": "audit-test",
    "name": "audit-pod",
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 201
  },
  ...
}
```

> **Question:** Why does the audit policy log secrets at `Metadata` level instead of `RequestResponse`?
>
> *Hint: `RequestResponse` level includes the request and response bodies. What would that mean for secrets?*

---

## Challenge Exercise

### Configure a Custom Audit Policy

Create a more comprehensive audit policy that:

1. Logs all authentication failures
2. Logs all RBAC-related changes at `RequestResponse` level
3. Logs all namespace creation/deletion at `RequestResponse` level
4. Logs all pod exec commands at `Metadata` level
5. Ignores read-only requests to configmaps in `kube-system`

```bash
cat <<'EOF' > /tmp/apiserver-lab/audit-policy-advanced.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Rule 1: Don't log health checks
  - level: None
    nonResourceURLs:
    - "/healthz*"
    - "/readyz*"
    - "/livez*"

  # Rule 2: Don't log read-only requests to configmaps in kube-system
  - level: None
    resources:
    - group: ""
      resources: ["configmaps"]
    namespaces: ["kube-system"]
    verbs: ["get", "list", "watch"]

  # Rule 3: Log all RBAC changes at RequestResponse level
  - level: RequestResponse
    resources:
    - group: "rbac.authorization.k8s.io"
      resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
    verbs: ["create", "update", "patch", "delete"]

  # Rule 4: Log namespace create/delete at RequestResponse level
  - level: RequestResponse
    resources:
    - group: ""
      resources: ["namespaces"]
    verbs: ["create", "delete"]

  # Rule 5: Log pod exec at Metadata level
  - level: Metadata
    resources:
    - group: ""
      resources: ["pods/exec", "pods/attach", "pods/portforward"]

  # Rule 6: Log secrets at Metadata level (never log secret data)
  - level: Metadata
    resources:
    - group: ""
      resources: ["secrets"]

  # Rule 7: Log pod changes at RequestResponse level
  - level: RequestResponse
    resources:
    - group: ""
      resources: ["pods", "pods/status"]
    verbs: ["create", "update", "patch", "delete"]

  # Rule 8: Log everything else at Request level
  - level: Request
    resources:
    - group: ""
    - group: "apps"
    - group: "batch"
    - group: "networking.k8s.io"

  # Rule 9: Catch-all at Metadata level
  - level: Metadata
    omitStages:
    - RequestReceived
EOF

echo "Advanced audit policy created at /tmp/apiserver-lab/audit-policy-advanced.yaml"
echo ""
echo "To apply this policy to the kind cluster, you would need to:"
echo "1. Copy the policy file into the control plane node"
echo "2. Update the API server manifest"
echo "3. Wait for the API server to restart"
echo ""

# Copy and apply
docker cp /tmp/apiserver-lab/audit-policy-advanced.yaml apiserver-lab-control-plane:/etc/kubernetes/audit-policy.yaml

echo "Policy copied. The API server will detect the change and restart automatically."
echo "Waiting for API server to come back..."
sleep 10

# Verify API server is running
kubectl get nodes 2>/dev/null && echo "API server is up!" || echo "API server is still restarting, wait a few more seconds..."
```

**Verify the new policy is working:**

```bash
# Create some events that should be captured by the new policy
kubectl create namespace audit-challenge-test
kubectl create role test-role --verb=get --resource=pods -n audit-challenge-test
kubectl create rolebinding test-binding --role=test-role --serviceaccount=default:default -n audit-challenge-test

# Check audit logs for RBAC events
docker exec apiserver-lab-control-plane tail -50 /var/log/kubernetes/audit.log | \
  python3 -c "
import json, sys
for line in sys.stdin:
    try:
        entry = json.loads(line.strip())
        resource = entry.get('objectRef', {}).get('resource', '')
        if resource in ['roles', 'rolebindings', 'clusterroles', 'clusterrolebindings']:
            level = entry.get('level', '')
            verb = entry.get('verb', '')
            name = entry.get('objectRef', {}).get('name', '')
            print(f'Level={level:20s} Verb={verb:10s} Resource={resource:20s} Name={name}')
    except json.JSONDecodeError:
        pass
"
```

**Expected Output:**

```
Level=RequestResponse    Verb=create    Resource=roles               Name=test-role
Level=RequestResponse    Verb=create    Resource=rolebindings        Name=test-binding
```

---

## Cleanup

```bash
# Delete test namespaces
kubectl delete namespace admission-test audit-test audit-challenge-test --ignore-not-found

# Delete RBAC test resources
kubectl delete sa test-sa --ignore-not-found
kubectl delete role pod-reader --ignore-not-found
kubectl delete rolebinding test-sa-pod-reader --ignore-not-found

# Delete the kind cluster
kind delete cluster --name apiserver-lab

# Remove temporary files
rm -rf /tmp/apiserver-lab
```

---

## Summary

In this lab, you explored the Kubernetes API server from a security perspective:

| Topic                  | What You Did                                                          |
|------------------------|-----------------------------------------------------------------------|
| API Server Flags       | Examined authorization modes, TLS settings, admission plugins          |
| Anonymous Auth         | Tested anonymous access and verified RBAC restrictions                 |
| Admission Controllers  | Tested PodSecurity, LimitRanger, and NamespaceLifecycle controllers    |
| Audit Logging          | Configured audit policies and analyzed audit log entries               |
| Custom Audit Policy    | Created an advanced policy with different logging levels per resource  |

Key takeaways:

- The API server is the **gateway** to the cluster; securing it is critical
- **RBAC** combined with **Node** authorization provides layered access control
- **Anonymous authentication** is enabled by default but RBAC limits its power
- **Admission controllers** enforce policies before objects are persisted to etcd
- **Audit logging** provides visibility into who did what, when, and from where
- Audit policies should log **secrets at Metadata level only** to avoid exposing sensitive data in logs

---

## Solutions

<details>
<summary>Question: What would happen with AlwaysAllow authorization?</summary>

If `--authorization-mode=AlwaysAllow` were set:

- Every authenticated request would be authorized regardless of RBAC policies
- Any user or service account could perform any action
- Even anonymous users (if anonymous auth is enabled) would have full access
- This completely defeats the purpose of RBAC and should NEVER be used in production
- It might be seen in development environments but is a critical security misconfiguration

The safe default is `--authorization-mode=Node,RBAC` which:

- `Node`: Authorizes kubelet requests based on the pods scheduled to their node
- `RBAC`: Uses Roles, ClusterRoles, and their bindings for all other authorization decisions

</details>

<details>
<summary>Question: Is exposing /version a security concern?</summary>

Exposing the `/version` endpoint to anonymous users is a mild security concern:

**Risk:** An attacker can determine the exact Kubernetes version without authenticating. This allows them to:

- Search for known CVEs for that specific version
- Craft exploits targeting known vulnerabilities
- Determine patch level to identify which fixes have been applied

**Mitigation:** In production, you may want to restrict this endpoint using an API server flag or a reverse proxy. However, many organizations accept this risk because:

- Version information can often be inferred through other means
- The effort to hide it may not justify the marginal security improvement
- Keeping the cluster patched and up-to-date is a more effective defense

**Best practice:** Focus on keeping the cluster updated rather than hiding the version. Security through obscurity is not a reliable defense.

</details>

<details>
<summary>Question: Why log secrets at Metadata level?</summary>

The audit policy logs secrets at `Metadata` level instead of `RequestResponse` because:

- **`Metadata` level** logs: who accessed the secret, when, from where, and the HTTP status code
- **`RequestResponse` level** would additionally log the request body (the secret data being created) and the response body (the secret data being returned)

If secrets were logged at `RequestResponse` level:

1. All secret values would be written in plaintext to the audit log
2. Anyone with access to the audit log could read all secrets
3. This defeats the purpose of using Kubernetes Secrets for sensitive data
4. Audit logs are often stored in less-secure logging systems

By logging at `Metadata` level, you still know:

- Who accessed which secret
- When the access occurred
- What verb was used (get, list, create, delete)
- What the response code was

This gives you security visibility without exposing the actual secret data.

</details>
