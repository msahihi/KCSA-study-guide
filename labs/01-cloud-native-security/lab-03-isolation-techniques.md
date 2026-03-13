# Lab 03: Isolation Techniques - Namespaces, Network Policies, and Multi-Tenancy

## Objectives

By the end of this lab, you will be able to:

- Create namespaces with resource quotas and limit ranges for tenant isolation
- Apply Pod Security Standards labels to enforce security baselines per namespace
- Implement default-deny network policies to control pod-to-pod communication
- Test and verify cross-namespace communication before and after policy enforcement
- Design a multi-tenant isolation strategy using Kubernetes-native controls

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- Basic understanding of Kubernetes namespaces and networking

## Estimated Time

45 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster with a CNI That Supports Network Policies

The default kind CNI (kindnet) has limited Network Policy support. We will use Calico for full Network Policy enforcement.

```bash
# Create a kind cluster configuration without the default CNI
cat <<'EOF' > /tmp/kind-isolation-lab.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: isolation-lab
networking:
  disableDefaultCNI: true
  podSubnet: "192.168.0.0/16"
nodes:
- role: control-plane
- role: worker
- role: worker
EOF

# Create the cluster
kind create cluster --config /tmp/kind-isolation-lab.yaml --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "isolation-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-isolation-lab"
```

### Exercise 1.2: Install Calico CNI

```bash
# Install Calico for Network Policy support
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/calico.yaml

# Wait for Calico to be ready (this may take 1-2 minutes)
kubectl wait --for=condition=Ready pods -l k8s-app=calico-node -n kube-system --timeout=120s
```

**Expected Output:**

```
configmap/calico-config created
customresourcedefinition.apiextensions.k8s.io/...
daemonset.apps/calico-node created
deployment.apps/calico-kube-controllers created
...
pod/calico-node-xxxxx condition met
pod/calico-node-yyyyy condition met
pod/calico-node-zzzzz condition met
```

### Exercise 1.3: Verify All Nodes Are Ready

```bash
kubectl get nodes
```

**Expected Output:**

```
NAME                          STATUS   ROLES           AGE     VERSION
isolation-lab-control-plane   Ready    control-plane   2m30s   v1.30.0
isolation-lab-worker          Ready    <none>          2m10s   v1.30.0
isolation-lab-worker2         Ready    <none>          2m10s   v1.30.0
```

---

## Part 2: Namespace Isolation with Resource Quotas

### Exercise 2.1: Create Tenant Namespaces

```bash
# Create namespaces for two tenants
kubectl create namespace tenant-a
kubectl create namespace tenant-b
kubectl create namespace shared-services
```

**Expected Output:**

```
namespace/tenant-a created
namespace/tenant-b created
namespace/shared-services created
```

### Exercise 2.2: Apply Resource Quotas

```bash
# Apply a resource quota to tenant-a
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: ResourceQuota
metadata:
  name: tenant-a-quota
  namespace: tenant-a
spec:
  hard:
    requests.cpu: "2"
    requests.memory: "2Gi"
    limits.cpu: "4"
    limits.memory: "4Gi"
    pods: "10"
    services: "5"
    secrets: "10"
    configmaps: "10"
    persistentvolumeclaims: "5"
EOF

# Apply a resource quota to tenant-b (smaller allocation)
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: ResourceQuota
metadata:
  name: tenant-b-quota
  namespace: tenant-b
spec:
  hard:
    requests.cpu: "1"
    requests.memory: "1Gi"
    limits.cpu: "2"
    limits.memory: "2Gi"
    pods: "5"
    services: "3"
    secrets: "5"
    configmaps: "5"
    persistentvolumeclaims: "2"
EOF
```

### Exercise 2.3: Apply Limit Ranges

```bash
# Apply default limits for containers in tenant-a
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: LimitRange
metadata:
  name: tenant-a-limits
  namespace: tenant-a
spec:
  limits:
  - default:
      cpu: "500m"
      memory: "256Mi"
    defaultRequest:
      cpu: "100m"
      memory: "128Mi"
    max:
      cpu: "2"
      memory: "1Gi"
    min:
      cpu: "50m"
      memory: "64Mi"
    type: Container
EOF

# Apply default limits for containers in tenant-b
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: LimitRange
metadata:
  name: tenant-b-limits
  namespace: tenant-b
spec:
  limits:
  - default:
      cpu: "250m"
      memory: "128Mi"
    defaultRequest:
      cpu: "50m"
      memory: "64Mi"
    max:
      cpu: "1"
      memory: "512Mi"
    min:
      cpu: "25m"
      memory: "32Mi"
    type: Container
EOF
```

### Exercise 2.4: Verify Quotas and Limits

```bash
# Check tenant-a quota
echo "=== Tenant A Resource Quota ==="
kubectl get resourcequota -n tenant-a
echo ""

# Check tenant-b quota
echo "=== Tenant B Resource Quota ==="
kubectl get resourcequota -n tenant-b
echo ""

# Check limit ranges
echo "=== Tenant A Limit Range ==="
kubectl describe limitrange tenant-a-limits -n tenant-a
```

**Expected Output (abbreviated):**

```
=== Tenant A Resource Quota ===
NAME             AGE   REQUEST                                       LIMIT
tenant-a-quota   10s   pods: 0/10, requests.cpu: 0/2, ...           limits.cpu: 0/4, ...

=== Tenant B Resource Quota ===
NAME             AGE   REQUEST                                       LIMIT
tenant-b-quota   10s   pods: 0/5, requests.cpu: 0/1, ...            limits.cpu: 0/2, ...

=== Tenant A Limit Range ===
Name:       tenant-a-limits
Namespace:  tenant-a
Type        Resource  Min   Max  Default Request  Default Limit  ...
----        --------  ---   ---  ---------------  -------------  ...
Container   cpu       50m   2    100m             500m           ...
Container   memory    64Mi  1Gi  128Mi            256Mi          ...
```

### Exercise 2.5: Test Resource Quota Enforcement

```bash
# Deploy a pod in tenant-a (should work)
kubectl run test-pod -n tenant-a --image=nginx:1.27-alpine --restart=Never

# Wait for it
kubectl wait --for=condition=Ready pod/test-pod -n tenant-a --timeout=30s

# Check that resources were automatically assigned by LimitRange
kubectl get pod test-pod -n tenant-a -o jsonpath='{.spec.containers[0].resources}' | python3 -m json.tool
```

**Expected Output:**

```
{
    "limits": {
        "cpu": "500m",
        "memory": "256Mi"
    },
    "requests": {
        "cpu": "100m",
        "memory": "128Mi"
    }
}
```

> **Question:** What happens if tenant-b tries to create more pods than their quota allows?
>
> *Hint: Try creating 6 pods in tenant-b which has a quota of 5.*

---

## Part 3: Pod Security Standards per Namespace

### Exercise 3.1: Apply Pod Security Standards Labels

```bash
# Tenant A: Restricted (most secure)
kubectl label namespace tenant-a \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Tenant B: Baseline (moderate security)
kubectl label namespace tenant-b \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Shared Services: Baseline enforce, restricted warn
kubectl label namespace shared-services \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted
```

### Exercise 3.2: Test PSS Enforcement on Tenant A (Restricted)

```bash
# Delete the previous test pod
kubectl delete pod test-pod -n tenant-a --ignore-not-found

# Try to create a basic pod without security context (should FAIL in restricted)
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: insecure-pod
  namespace: tenant-a
spec:
  containers:
  - name: app
    image: nginx:1.27-alpine
EOF
```

**Expected Output:**

```
Error from server (Forbidden): error when creating "STDIN": pods "insecure-pod" is
forbidden: violates PodSecurity "restricted:latest": allowPrivilegeEscalation != false
(container "app" must set securityContext.allowPrivilegeEscalation=false),
unrestricted capabilities (container "app" must set securityContext.capabilities.drop=["ALL"]),
runAsNonRoot != true (pod or container "app" must set securityContext.runAsNonRoot=true),
seccompProfile (pod or container "app" must set securityContext.seccompProfile.type to
"RuntimeDefault" or "Localhost")
```

### Exercise 3.3: Create a Compliant Pod for Tenant A

```bash
# Create a pod that meets the restricted PSS requirements
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
  namespace: tenant-a
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: "100m"
        memory: "128Mi"
      limits:
        cpu: "500m"
        memory: "256Mi"
EOF

kubectl wait --for=condition=Ready pod/secure-pod -n tenant-a --timeout=30s
echo "Pod created successfully in restricted namespace!"
```

**Expected Output:**

```
pod/secure-pod created
pod/secure-pod condition met
Pod created successfully in restricted namespace!
```

### Exercise 3.4: Test PSS on Tenant B (Baseline)

```bash
# A basic pod works in baseline (no privileged, no hostNetwork, etc.)
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: basic-pod
  namespace: tenant-b
spec:
  containers:
  - name: app
    image: nginx:1.27-alpine
EOF

kubectl wait --for=condition=Ready pod/basic-pod -n tenant-b --timeout=30s
echo "Basic pod works in baseline namespace"

# But a privileged pod should FAIL
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
  namespace: tenant-b
spec:
  containers:
  - name: app
    image: nginx:1.27-alpine
    securityContext:
      privileged: true
EOF
```

**Expected Output:**

```
pod/basic-pod created
pod/basic-pod condition met
Basic pod works in baseline namespace

Error from server (Forbidden): error when creating "STDIN": pods "privileged-pod" is
forbidden: violates PodSecurity "baseline:latest": privileged
(container "app" must not set securityContext.privileged=true)
```

---

## Part 4: Network Policy Isolation

### Exercise 4.1: Deploy Test Applications

```bash
# Deploy apps in tenant-a
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: web-a
  namespace: tenant-a
  labels:
    app: web
    tenant: a
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: web
    image: nginx:1.27-alpine
    command: ["sh", "-c", "echo 'Tenant A Web' > /tmp/index.html && httpd -f -p 8080 -h /tmp"]
    ports:
    - containerPort: 8080
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: false
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
EOF

# Deploy apps in tenant-b
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: web-b
  namespace: tenant-b
  labels:
    app: web
    tenant: b
spec:
  containers:
  - name: web
    image: nginx:1.27-alpine
    command: ["sh", "-c", "echo 'Tenant B Web' > /tmp/index.html && httpd -f -p 8080 -h /tmp"]
    ports:
    - containerPort: 8080
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
EOF

# Wait for pods to be ready
kubectl wait --for=condition=Ready pod/web-a -n tenant-a --timeout=60s
kubectl wait --for=condition=Ready pod/web-b -n tenant-b --timeout=60s

# Get pod IPs
echo "=== Pod IPs ==="
TENANT_A_IP=$(kubectl get pod web-a -n tenant-a -o jsonpath='{.status.podIP}')
TENANT_B_IP=$(kubectl get pod web-b -n tenant-b -o jsonpath='{.status.podIP}')
echo "Tenant A web-a IP: $TENANT_A_IP"
echo "Tenant B web-b IP: $TENANT_B_IP"
```

### Exercise 4.2: Test Cross-Namespace Communication (Before Policies)

```bash
# Get IPs
TENANT_A_IP=$(kubectl get pod web-a -n tenant-a -o jsonpath='{.status.podIP}')
TENANT_B_IP=$(kubectl get pod web-b -n tenant-b -o jsonpath='{.status.podIP}')

# Test: tenant-a can reach tenant-b (BEFORE network policies)
echo "--- Before Network Policies ---"
echo "Testing tenant-a -> tenant-b:"
kubectl exec web-a -n tenant-a -- wget -qO- --timeout=3 http://${TENANT_B_IP}:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied"

echo ""
echo "Testing tenant-b -> tenant-a:"
kubectl exec web-b -n tenant-b -- wget -qO- --timeout=3 http://${TENANT_A_IP}:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied"
```

**Expected Output:**

```
--- Before Network Policies ---
Testing tenant-a -> tenant-b:
Tenant B Web
SUCCESS: Connection allowed

Testing tenant-b -> tenant-a:
Tenant A Web
SUCCESS: Connection allowed
```

### Exercise 4.3: Apply Default-Deny Network Policies

```bash
# Default deny all ingress and egress for tenant-a
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: tenant-a
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
EOF

# Default deny all ingress and egress for tenant-b
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: tenant-b
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
EOF

echo "Default deny policies applied to both tenant namespaces"
```

### Exercise 4.4: Test Cross-Namespace Communication (After Policies)

```bash
# Get IPs again (they haven't changed)
TENANT_A_IP=$(kubectl get pod web-a -n tenant-a -o jsonpath='{.status.podIP}')
TENANT_B_IP=$(kubectl get pod web-b -n tenant-b -o jsonpath='{.status.podIP}')

echo "--- After Default-Deny Network Policies ---"
echo "Testing tenant-a -> tenant-b:"
kubectl exec web-a -n tenant-a -- wget -qO- --timeout=3 http://${TENANT_B_IP}:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied"

echo ""
echo "Testing tenant-b -> tenant-a:"
kubectl exec web-b -n tenant-b -- wget -qO- --timeout=3 http://${TENANT_A_IP}:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied"

echo ""
echo "Testing tenant-a internal (DNS):"
kubectl exec web-a -n tenant-a -- wget -qO- --timeout=3 http://web-a.tenant-a.svc.cluster.local:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied (expected - even DNS is blocked)"
```

**Expected Output:**

```
--- After Default-Deny Network Policies ---
Testing tenant-a -> tenant-b:
BLOCKED: Connection denied

Testing tenant-b -> tenant-a:
BLOCKED: Connection denied

Testing tenant-a internal (DNS):
BLOCKED: Connection denied (expected - even DNS is blocked)
```

### Exercise 4.5: Allow Intra-Namespace Communication and DNS

```bash
# Allow pods within tenant-a to communicate with each other and DNS
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-same-namespace
  namespace: tenant-a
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
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
EOF

# Same for tenant-b
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-same-namespace
  namespace: tenant-b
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
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
EOF

echo "Intra-namespace and DNS policies applied"
```

### Exercise 4.6: Verify Isolation

```bash
TENANT_A_IP=$(kubectl get pod web-a -n tenant-a -o jsonpath='{.status.podIP}')
TENANT_B_IP=$(kubectl get pod web-b -n tenant-b -o jsonpath='{.status.podIP}')

echo "--- After Allow Same-Namespace Policies ---"

echo "Testing tenant-a -> tenant-b (cross-namespace, should be BLOCKED):"
kubectl exec web-a -n tenant-a -- wget -qO- --timeout=3 http://${TENANT_B_IP}:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied"

echo ""
echo "Testing tenant-b -> tenant-a (cross-namespace, should be BLOCKED):"
kubectl exec web-b -n tenant-b -- wget -qO- --timeout=3 http://${TENANT_A_IP}:8080 2>/dev/null && echo "SUCCESS: Connection allowed" || echo "BLOCKED: Connection denied"

echo ""
echo "Testing DNS resolution from tenant-a (should work):"
kubectl exec web-a -n tenant-a -- nslookup kubernetes.default.svc.cluster.local 2>/dev/null && echo "SUCCESS: DNS works" || echo "BLOCKED: DNS failed"
```

**Expected Output:**

```
--- After Allow Same-Namespace Policies ---
Testing tenant-a -> tenant-b (cross-namespace, should be BLOCKED):
BLOCKED: Connection denied

Testing tenant-b -> tenant-a (cross-namespace, should be BLOCKED):
BLOCKED: Connection denied

Testing DNS resolution from tenant-a (should work):
Server:    10.96.0.10
Address 1: 10.96.0.10 kube-dns.kube-system.svc.cluster.local

Name:      kubernetes.default.svc.cluster.local
Address 1: 10.96.0.1 kubernetes.default.svc.cluster.local
SUCCESS: DNS works
```

---

## Part 5: Allowing Specific Cross-Namespace Access

### Exercise 5.1: Deploy a Shared Service

```bash
# Deploy a shared monitoring service
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: monitoring
  namespace: shared-services
  labels:
    app: monitoring
    role: shared
spec:
  containers:
  - name: monitoring
    image: nginx:1.27-alpine
    command: ["sh", "-c", "echo 'Monitoring Service OK' > /tmp/index.html && httpd -f -p 8080 -h /tmp"]
    ports:
    - containerPort: 8080
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
EOF

kubectl wait --for=condition=Ready pod/monitoring -n shared-services --timeout=60s
```

### Exercise 5.2: Allow Tenants to Access Shared Services

```bash
# Label the shared-services namespace for NetworkPolicy selectors
kubectl label namespace shared-services purpose=shared

# Allow tenant-a egress to shared-services
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-egress-to-shared
  namespace: tenant-a
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          purpose: shared
    ports:
    - protocol: TCP
      port: 8080
EOF

# Allow shared-services to receive traffic from both tenants
kubectl label namespace tenant-a tenant=a
kubectl label namespace tenant-b tenant=b

cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-ingress-from-tenants
  namespace: shared-services
spec:
  podSelector:
    matchLabels:
      role: shared
  policyTypes:
  - Ingress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          tenant: a
    - namespaceSelector:
        matchLabels:
          tenant: b
    ports:
    - protocol: TCP
      port: 8080
EOF
```

### Exercise 5.3: Verify Selective Access

```bash
MONITORING_IP=$(kubectl get pod monitoring -n shared-services -o jsonpath='{.status.podIP}')

echo "Testing tenant-a -> shared-services (should WORK):"
kubectl exec web-a -n tenant-a -- wget -qO- --timeout=3 http://${MONITORING_IP}:8080 2>/dev/null && echo "SUCCESS" || echo "BLOCKED"

echo ""
echo "Testing tenant-b -> shared-services (should be BLOCKED - no egress rule for tenant-b yet):"
kubectl exec web-b -n tenant-b -- wget -qO- --timeout=3 http://${MONITORING_IP}:8080 2>/dev/null && echo "SUCCESS" || echo "BLOCKED"
```

**Expected Output:**

```
Testing tenant-a -> shared-services (should WORK):
Monitoring Service OK
SUCCESS

Testing tenant-b -> shared-services (should be BLOCKED - no egress rule for tenant-b yet):
BLOCKED
```

> **Question:** Why can tenant-a access the monitoring service but tenant-b cannot, even though the shared-services ingress policy allows both?
>
> *Hint: Network policies are additive. Both the source egress AND the destination ingress policies must allow the traffic.*

---

## Part 6: Review the Complete Isolation Setup

### Exercise 6.1: List All Network Policies

```bash
echo "=== Network Policies Across All Namespaces ==="
for ns in tenant-a tenant-b shared-services; do
  echo ""
  echo "--- Namespace: $ns ---"
  kubectl get networkpolicies -n $ns
done
```

**Expected Output:**

```
=== Network Policies Across All Namespaces ===

--- Namespace: tenant-a ---
NAME                      POD-SELECTOR   AGE
allow-egress-to-shared    <none>         2m
allow-same-namespace      <none>         5m
default-deny-all          <none>         8m

--- Namespace: tenant-b ---
NAME                   POD-SELECTOR   AGE
allow-same-namespace   <none>         5m
default-deny-all       <none>         8m

--- Namespace: shared-services ---
NAME                          POD-SELECTOR   AGE
allow-ingress-from-tenants    role=shared    2m
```

---

## Challenge Exercise

### Multi-Tenant Isolation Setup

Design and implement a complete multi-tenant isolation setup with a third tenant (`tenant-c`) that has the following requirements:

1. **Namespace:** `tenant-c` with a resource quota of 500m CPU / 512Mi memory
2. **Pod Security:** Restricted level enforcement
3. **Network Policy:** Default deny, plus:
   - Allow intra-namespace communication
   - Allow DNS resolution
   - Allow access to shared-services on port 8080
   - Allow egress to external HTTPS (port 443) only
4. **Verification:** Deploy a test pod and verify all policies work

```bash
# Step 1: Create the namespace
kubectl create namespace tenant-c
kubectl label namespace tenant-c tenant=c

# Step 2: Apply Pod Security Standards
kubectl label namespace tenant-c \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Step 3: Apply Resource Quota
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: ResourceQuota
metadata:
  name: tenant-c-quota
  namespace: tenant-c
spec:
  hard:
    requests.cpu: "500m"
    requests.memory: "512Mi"
    limits.cpu: "1"
    limits.memory: "1Gi"
    pods: "5"
EOF

# Step 4: Apply LimitRange
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: LimitRange
metadata:
  name: tenant-c-limits
  namespace: tenant-c
spec:
  limits:
  - default:
      cpu: "200m"
      memory: "128Mi"
    defaultRequest:
      cpu: "50m"
      memory: "64Mi"
    type: Container
EOF

# Step 5: Apply Network Policies
# Default deny
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: tenant-c
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
EOF

# Allow same namespace + DNS
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-same-namespace-and-dns
  namespace: tenant-c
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
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
EOF

# Allow egress to shared services
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-egress-to-shared
  namespace: tenant-c
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          purpose: shared
    ports:
    - protocol: TCP
      port: 8080
EOF

# Allow egress to external HTTPS
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-egress-external-https
  namespace: tenant-c
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
    ports:
    - protocol: TCP
      port: 443
EOF

# Step 6: Deploy and test
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: test-c
  namespace: tenant-c
  labels:
    app: test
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
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
EOF

kubectl wait --for=condition=Ready pod/test-c -n tenant-c --timeout=60s
echo "Tenant C setup complete!"

# Verify
echo ""
echo "=== Verification ==="
echo "Network policies:"
kubectl get networkpolicies -n tenant-c
echo ""
echo "Resource quota:"
kubectl get resourcequota -n tenant-c
echo ""
echo "Pod status:"
kubectl get pods -n tenant-c
```

---

## Cleanup

```bash
# Delete namespaces (this removes all resources within them)
kubectl delete namespace tenant-a tenant-b tenant-c shared-services --ignore-not-found

# Delete the kind cluster
kind delete cluster --name isolation-lab

# Remove temporary files
rm -f /tmp/kind-isolation-lab.yaml
```

---

## Summary

In this lab, you implemented multiple layers of tenant isolation:

| Isolation Layer       | What You Did                                                          |
|-----------------------|-----------------------------------------------------------------------|
| Namespace Separation  | Created separate namespaces per tenant                                |
| Resource Quotas       | Limited CPU, memory, and object counts per tenant                     |
| Limit Ranges          | Set default and maximum resource limits for containers                |
| Pod Security Standards| Enforced restricted or baseline security profiles per namespace       |
| Network Policies      | Implemented default-deny with selective allow rules                   |
| Cross-Namespace Access| Configured controlled access to shared services                       |

Key takeaways:

- **Defense in depth** requires combining multiple isolation mechanisms
- **Default deny** network policies are essential for multi-tenant security
- **Pod Security Standards** prevent tenants from running privileged workloads
- **Resource quotas** prevent one tenant from consuming all cluster resources
- Network policies require **both** egress (source) and ingress (destination) rules to allow traffic

---

## Solutions

<details>
<summary>Question: What happens if tenant-b exceeds pod quota?</summary>

When tenant-b tries to create more pods than the quota allows:

```bash
# This would fail with:
Error from server (Forbidden): pods "test-pod-6" is forbidden: exceeded quota:
tenant-b-quota, requested: pods=1, used: pods=5, limited: pods=5
```

Resource quotas are enforced by the API server's ResourceQuota admission controller. Once a quota is reached, the API server rejects any new resource creation requests that would exceed it.

</details>

<details>
<summary>Question: Why can tenant-a access shared-services but tenant-b cannot?</summary>

Network policies are **additive** but they must be satisfied on **both** sides of the connection:

1. **Tenant-a** has an `allow-egress-to-shared` policy that permits outgoing traffic to the `shared-services` namespace on port 8080.
2. **Shared-services** has an `allow-ingress-from-tenants` policy that permits incoming traffic from namespaces labeled `tenant: a` or `tenant: b`.

For tenant-a, both conditions are met:

- Egress is allowed (tenant-a has the egress policy)
- Ingress is allowed (shared-services allows from tenant-a)

For tenant-b:

- Egress is NOT allowed (tenant-b only has `default-deny-all` and `allow-same-namespace`)
- Even though ingress is allowed at the destination, the traffic never leaves tenant-b

Both the source egress policy and the destination ingress policy must allow the connection for traffic to flow.

</details>

<details>
<summary>Challenge Exercise: Verification Commands</summary>

After completing the challenge, run these verification commands:

```bash
# Verify tenant-c isolation
MONITORING_IP=$(kubectl get pod monitoring -n shared-services -o jsonpath='{.status.podIP}')
TENANT_A_IP=$(kubectl get pod web-a -n tenant-a -o jsonpath='{.status.podIP}')

echo "1. Access to shared-services (should WORK):"
kubectl exec test-c -n tenant-c -- wget -qO- --timeout=3 http://${MONITORING_IP}:8080

echo "2. Access to tenant-a (should FAIL):"
kubectl exec test-c -n tenant-c -- wget -qO- --timeout=3 http://${TENANT_A_IP}:8080 2>/dev/null || echo "BLOCKED as expected"

echo "3. DNS resolution (should WORK):"
kubectl exec test-c -n tenant-c -- nslookup kubernetes.default 2>/dev/null && echo "DNS works"

echo "4. Resource quota:"
kubectl describe resourcequota tenant-c-quota -n tenant-c
```

</details>
