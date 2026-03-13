# Lab 03: Network Policies

## Objectives

By the end of this lab, you will be able to:

- Deploy a multi-tier application (frontend, backend, database) in Kubernetes
- Implement default-deny network policies to block all traffic by default
- Create targeted allow policies for specific traffic patterns (frontend to backend, backend to database)
- Configure DNS egress rules to allow name resolution while blocking other traffic
- Design a complete network policy set for a microservices application

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- Basic understanding of Kubernetes networking and TCP/IP

## Estimated Time

45 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster with Calico CNI

The default kind CNI has limited Network Policy support. We use Calico for full enforcement.

```bash
# Create a kind cluster configuration with Calico
cat <<'EOF' > /tmp/kind-netpol-lab.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: netpol-lab
networking:
  disableDefaultCNI: true
  podSubnet: "192.168.0.0/16"
nodes:
- role: control-plane
- role: worker
- role: worker
EOF

kind create cluster --config /tmp/kind-netpol-lab.yaml --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "netpol-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-netpol-lab"
```

### Exercise 1.2: Install Calico

```bash
# Install Calico
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/calico.yaml

# Wait for Calico pods to be ready
echo "Waiting for Calico to be ready (this may take 1-2 minutes)..."
kubectl wait --for=condition=Ready pods -l k8s-app=calico-node -n kube-system --timeout=120s

# Verify all nodes are Ready
kubectl get nodes
```

**Expected Output:**

```
configmap/calico-config created
...
pod/calico-node-xxxxx condition met
pod/calico-node-yyyyy condition met
pod/calico-node-zzzzz condition met

NAME                       STATUS   ROLES           AGE   VERSION
netpol-lab-control-plane   Ready    control-plane   90s   v1.30.0
netpol-lab-worker          Ready    <none>          70s   v1.30.0
netpol-lab-worker2         Ready    <none>          70s   v1.30.0
```

---

## Part 2: Deploying a Multi-Tier Application

### Exercise 2.1: Create the Application Namespace

```bash
kubectl create namespace webapp
```

### Exercise 2.2: Deploy the Database Tier

```bash
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: database
  namespace: webapp
  labels:
    app: webapp
    tier: database
spec:
  containers:
  - name: db
    image: nginx:1.27-alpine
    command: ["sh", "-c", "echo 'Database Response: OK' > /tmp/index.html && httpd -f -p 5432 -h /tmp"]
    ports:
    - containerPort: 5432
      name: db
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
---
apiVersion: v1
kind: Service
metadata:
  name: database
  namespace: webapp
spec:
  selector:
    tier: database
  ports:
  - port: 5432
    targetPort: 5432
    name: db
EOF

echo "Database tier deployed"
```

### Exercise 2.3: Deploy the Backend Tier

```bash
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: backend
  namespace: webapp
  labels:
    app: webapp
    tier: backend
spec:
  containers:
  - name: api
    image: nginx:1.27-alpine
    command: ["sh", "-c", "echo 'Backend API Response: OK' > /tmp/index.html && httpd -f -p 8080 -h /tmp"]
    ports:
    - containerPort: 8080
      name: api
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
---
apiVersion: v1
kind: Service
metadata:
  name: backend
  namespace: webapp
spec:
  selector:
    tier: backend
  ports:
  - port: 8080
    targetPort: 8080
    name: api
EOF

echo "Backend tier deployed"
```

### Exercise 2.4: Deploy the Frontend Tier

```bash
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: frontend
  namespace: webapp
  labels:
    app: webapp
    tier: frontend
spec:
  containers:
  - name: web
    image: nginx:1.27-alpine
    command: ["sh", "-c", "echo 'Frontend Response: OK' > /tmp/index.html && httpd -f -p 80 -h /tmp"]
    ports:
    - containerPort: 80
      name: http
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
---
apiVersion: v1
kind: Service
metadata:
  name: frontend
  namespace: webapp
spec:
  selector:
    tier: frontend
  ports:
  - port: 80
    targetPort: 80
    name: http
EOF

echo "Frontend tier deployed"
```

### Exercise 2.5: Deploy a Test Pod (attacker simulation)

```bash
# Deploy a pod outside the webapp namespace to simulate external access
kubectl create namespace external
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: attacker
  namespace: external
  labels:
    role: test
spec:
  containers:
  - name: tools
    image: nginx:1.27-alpine
    command: ["sleep", "3600"]
    resources:
      requests:
        cpu: "50m"
        memory: "64Mi"
      limits:
        cpu: "200m"
        memory: "128Mi"
EOF

# Wait for all pods to be ready
kubectl wait --for=condition=Ready pods --all -n webapp --timeout=60s
kubectl wait --for=condition=Ready pod/attacker -n external --timeout=60s
echo ""
echo "=== All Pods ==="
kubectl get pods -n webapp -o wide
kubectl get pods -n external -o wide
```

**Expected Output:**

```
=== All Pods ===
NAME       READY   STATUS    RESTARTS   AGE   IP              NODE                ...
backend    1/1     Running   0          30s   192.168.x.x     netpol-lab-worker   ...
database   1/1     Running   0          40s   192.168.x.x     netpol-lab-worker2  ...
frontend   1/1     Running   0          20s   192.168.x.x     netpol-lab-worker   ...

NAME       READY   STATUS    RESTARTS   AGE   IP              NODE                ...
attacker   1/1     Running   0          15s   192.168.x.x     netpol-lab-worker2  ...
```

---

## Part 3: Testing Connectivity Without Network Policies

### Exercise 3.1: Test All Communication Paths

```bash
echo "============================================"
echo "  Connectivity Test: NO Network Policies"
echo "============================================"
echo ""

# Get pod IPs
DB_IP=$(kubectl get pod database -n webapp -o jsonpath='{.status.podIP}')
BACKEND_IP=$(kubectl get pod backend -n webapp -o jsonpath='{.status.podIP}')
FRONTEND_IP=$(kubectl get pod frontend -n webapp -o jsonpath='{.status.podIP}')

echo "Database IP:  $DB_IP"
echo "Backend IP:   $BACKEND_IP"
echo "Frontend IP:  $FRONTEND_IP"
echo ""

# Test matrix
echo "From        -> To         | Port  | Result"
echo "----------- | ---------- | ----- | ------"

# Frontend -> Backend (expected traffic)
result=$(kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://${BACKEND_IP}:8080 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "frontend    -> backend    | 8080  | $result"

# Frontend -> Database (should NOT be allowed later)
result=$(kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "frontend    -> database   | 5432  | $result"

# Backend -> Database (expected traffic)
result=$(kubectl exec backend -n webapp -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "backend     -> database   | 5432  | $result"

# Backend -> Frontend (should NOT be needed)
result=$(kubectl exec backend -n webapp -- wget -qO- --timeout=3 http://${FRONTEND_IP}:80 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "backend     -> frontend   | 80    | $result"

# Database -> Backend (should NOT be allowed)
result=$(kubectl exec database -n webapp -- wget -qO- --timeout=3 http://${BACKEND_IP}:8080 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "database    -> backend    | 8080  | $result"

# External -> Database (should be BLOCKED later)
result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> database   | 5432  | $result"

# External -> Frontend (external access)
result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${FRONTEND_IP}:80 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> frontend   | 80    | $result"
```

**Expected Output:**

```
============================================
  Connectivity Test: NO Network Policies
============================================

Database IP:  192.168.x.x
Backend IP:   192.168.x.x
Frontend IP:  192.168.x.x

From        -> To         | Port  | Result
----------- | ---------- | ----- | ------
frontend    -> backend    | 8080  | OPEN
frontend    -> database   | 5432  | OPEN
backend     -> database   | 5432  | OPEN
backend     -> frontend   | 80    | OPEN
database    -> backend    | 8080  | OPEN
attacker    -> database   | 5432  | OPEN
attacker    -> frontend   | 80    | OPEN
```

> **Observation:** Without network policies, ALL traffic is allowed. Any pod can communicate with any other pod across namespaces. This is the default Kubernetes behavior and a significant security concern.

---

## Part 4: Implementing Default-Deny Policies

### Exercise 4.1: Apply Default-Deny Ingress and Egress

```bash
# Default deny ALL traffic in the webapp namespace
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: webapp
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
EOF

echo "Default deny policy applied to webapp namespace"
```

### Exercise 4.2: Verify Default Deny

```bash
echo "============================================"
echo "  Connectivity Test: Default Deny Applied"
echo "============================================"
echo ""

DB_IP=$(kubectl get pod database -n webapp -o jsonpath='{.status.podIP}')
BACKEND_IP=$(kubectl get pod backend -n webapp -o jsonpath='{.status.podIP}')
FRONTEND_IP=$(kubectl get pod frontend -n webapp -o jsonpath='{.status.podIP}')

echo "From        -> To         | Port  | Result"
echo "----------- | ---------- | ----- | ------"

result=$(kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://${BACKEND_IP}:8080 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "frontend    -> backend    | 8080  | $result"

result=$(kubectl exec backend -n webapp -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "backend     -> database   | 5432  | $result"

result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> database   | 5432  | $result"

result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${FRONTEND_IP}:80 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> frontend   | 80    | $result"
```

**Expected Output:**

```
============================================
  Connectivity Test: Default Deny Applied
============================================

From        -> To         | Port  | Result
----------- | ---------- | ----- | ------
frontend    -> backend    | 8080  | BLOCKED
backend     -> database   | 5432  | BLOCKED
attacker    -> database   | 5432  | BLOCKED
attacker    -> frontend   | 80    | BLOCKED
```

> **All traffic is now blocked.** We will selectively allow only the traffic patterns our application needs.

---

## Part 5: Allowing Specific Traffic Patterns

### Exercise 5.1: Allow DNS Resolution for All Pods

DNS must be allowed first, otherwise pods cannot resolve service names.

```bash
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: webapp
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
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

echo "DNS egress policy applied"

# Verify DNS works
echo ""
echo "Testing DNS resolution:"
kubectl exec frontend -n webapp -- nslookup backend.webapp.svc.cluster.local 2>/dev/null && echo "DNS: OK" || echo "DNS: FAILED"
```

**Expected Output:**

```
DNS egress policy applied

Testing DNS resolution:
Server:    10.96.0.10
Address 1: 10.96.0.10 kube-dns.kube-system.svc.cluster.local

Name:      backend.webapp.svc.cluster.local
Address 1: 10.x.x.x backend.webapp.svc.cluster.local
DNS: OK
```

### Exercise 5.2: Allow Frontend to Receive External Traffic

```bash
# Allow ingress to frontend on port 80 from any source
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-ingress
  namespace: webapp
spec:
  podSelector:
    matchLabels:
      tier: frontend
  policyTypes:
  - Ingress
  ingress:
  - ports:
    - protocol: TCP
      port: 80
EOF

echo "Frontend ingress policy applied"
```

### Exercise 5.3: Allow Frontend to Backend Traffic

```bash
# Allow frontend to send traffic to backend on port 8080
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-to-backend-egress
  namespace: webapp
spec:
  podSelector:
    matchLabels:
      tier: frontend
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          tier: backend
    ports:
    - protocol: TCP
      port: 8080
EOF

# Allow backend to receive traffic from frontend
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-ingress-from-frontend
  namespace: webapp
spec:
  podSelector:
    matchLabels:
      tier: backend
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          tier: frontend
    ports:
    - protocol: TCP
      port: 8080
EOF

echo "Frontend -> Backend policies applied"
```

### Exercise 5.4: Allow Backend to Database Traffic

```bash
# Allow backend to send traffic to database on port 5432
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-to-database-egress
  namespace: webapp
spec:
  podSelector:
    matchLabels:
      tier: backend
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          tier: database
    ports:
    - protocol: TCP
      port: 5432
EOF

# Allow database to receive traffic from backend only
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: database-ingress-from-backend
  namespace: webapp
spec:
  podSelector:
    matchLabels:
      tier: database
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          tier: backend
    ports:
    - protocol: TCP
      port: 5432
EOF

echo "Backend -> Database policies applied"
```

### Exercise 5.5: Verify the Complete Traffic Matrix

```bash
echo "============================================"
echo "  Connectivity Test: Selective Allow Policies"
echo "============================================"
echo ""

DB_IP=$(kubectl get pod database -n webapp -o jsonpath='{.status.podIP}')
BACKEND_IP=$(kubectl get pod backend -n webapp -o jsonpath='{.status.podIP}')
FRONTEND_IP=$(kubectl get pod frontend -n webapp -o jsonpath='{.status.podIP}')

echo "From        -> To         | Port  | Expected | Result"
echo "----------- | ---------- | ----- | -------- | ------"

# Expected ALLOWED traffic
result=$(kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://${BACKEND_IP}:8080 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "frontend    -> backend    | 8080  | OPEN     | $result"

result=$(kubectl exec backend -n webapp -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "backend     -> database   | 5432  | OPEN     | $result"

result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${FRONTEND_IP}:80 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> frontend   | 80    | OPEN     | $result"

echo ""

# Expected BLOCKED traffic
result=$(kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "frontend    -> database   | 5432  | BLOCKED  | $result"

result=$(kubectl exec backend -n webapp -- wget -qO- --timeout=3 http://${FRONTEND_IP}:80 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "backend     -> frontend   | 80    | BLOCKED  | $result"

result=$(kubectl exec database -n webapp -- wget -qO- --timeout=3 http://${BACKEND_IP}:8080 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "database    -> backend    | 8080  | BLOCKED  | $result"

result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${DB_IP}:5432 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> database   | 5432  | BLOCKED  | $result"

result=$(kubectl exec attacker -n external -- wget -qO- --timeout=3 http://${BACKEND_IP}:8080 2>/dev/null && echo "OPEN" || echo "BLOCKED")
echo "attacker    -> backend    | 8080  | BLOCKED  | $result"
```

**Expected Output:**

```
============================================
  Connectivity Test: Selective Allow Policies
============================================

From        -> To         | Port  | Expected | Result
----------- | ---------- | ----- | -------- | ------
frontend    -> backend    | 8080  | OPEN     | OPEN
backend     -> database   | 5432  | OPEN     | OPEN
attacker    -> frontend   | 80    | OPEN     | OPEN

frontend    -> database   | 5432  | BLOCKED  | BLOCKED
backend     -> frontend   | 80    | BLOCKED  | BLOCKED
database    -> backend    | 8080  | BLOCKED  | BLOCKED
attacker    -> database   | 5432  | BLOCKED  | BLOCKED
attacker    -> backend    | 8080  | BLOCKED  | BLOCKED
```

> **The traffic flow now follows the intended architecture:**
> External users -> Frontend -> Backend -> Database.
> No other paths are allowed.

---

## Part 6: DNS Egress Rules

### Exercise 6.1: Test DNS-Based Service Discovery

```bash
# Frontend can resolve backend via DNS and connect using the service name
echo "=== Frontend DNS + Service access ==="
kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://backend.webapp.svc.cluster.local:8080
echo ""

# Backend can resolve database via DNS and connect using the service name
echo "=== Backend DNS + Service access ==="
kubectl exec backend -n webapp -- wget -qO- --timeout=3 http://database.webapp.svc.cluster.local:5432
echo ""

# Frontend CANNOT resolve external domains (no external egress allowed)
echo "=== Frontend external DNS (should fail - no external egress) ==="
kubectl exec frontend -n webapp -- wget -qO- --timeout=3 http://example.com 2>&1 | head -3
echo ""
```

**Expected Output:**

```
=== Frontend DNS + Service access ===
Backend API Response: OK

=== Backend DNS + Service access ===
Database Response: OK

=== Frontend external DNS (should fail - no external egress) ===
wget: can't connect to remote host (93.184.215.14): Connection timed out
```

### Exercise 6.2: Understanding the DNS Policy

```bash
echo "=== Understanding DNS Network Policy ==="
echo ""
echo "The allow-dns policy permits:"
echo "  - UDP/TCP port 53 egress to pods labeled k8s-app=kube-dns"
echo "  - This means all pods can resolve ANY DNS name"
echo "  - But they can only CONNECT to endpoints allowed by other policies"
echo ""
echo "Key distinction:"
echo "  - DNS resolution: ALLOWED (the name resolves to an IP)"
echo "  - TCP connection: BLOCKED (no egress policy for external IPs)"
echo ""
echo "This is why frontend can resolve example.com but cannot connect to it."
```

---

## Part 7: Review Complete Policy Set

### Exercise 7.1: List All Network Policies

```bash
echo "=== Complete Network Policy Set ==="
kubectl get networkpolicies -n webapp

echo ""
echo "=== Policy Details ==="
for policy in $(kubectl get networkpolicies -n webapp -o jsonpath='{.items[*].metadata.name}'); do
  echo ""
  echo "--- $policy ---"
  kubectl describe networkpolicy "$policy" -n webapp | grep -A 20 "Spec:"
done
```

### Exercise 7.2: Visualize the Traffic Flow

```bash
echo "=== Network Traffic Flow Diagram ==="
echo ""
echo "  [External/Internet]"
echo "         |"
echo "         | Port 80 (allowed by: frontend-ingress)"
echo "         v"
echo "  +--------------+"
echo "  |   Frontend   |"
echo "  |   (tier:     |"
echo "  |   frontend)  |"
echo "  +--------------+"
echo "         |"
echo "         | Port 8080 (allowed by: frontend-to-backend-egress"
echo "         |                        + backend-ingress-from-frontend)"
echo "         v"
echo "  +--------------+"
echo "  |   Backend    |"
echo "  |   (tier:     |"
echo "  |   backend)   |"
echo "  +--------------+"
echo "         |"
echo "         | Port 5432 (allowed by: backend-to-database-egress"
echo "         |                        + database-ingress-from-backend)"
echo "         v"
echo "  +--------------+"
echo "  |   Database   |"
echo "  |   (tier:     |"
echo "  |   database)  |"
echo "  +--------------+"
echo ""
echo "  All other traffic: BLOCKED by default-deny-all"
echo "  DNS (port 53): ALLOWED for all pods by allow-dns"
```

---

## Challenge Exercise

### Complete Network Policy Set for a Microservices Application

Design and implement network policies for a more complex application with the following architecture:

```
                    [Internet]
                        |
              +---------+---------+
              |                   |
         [api-gateway]     [admin-panel]
              |                   |
     +--------+--------+         |
     |                  |         |
 [user-svc]       [order-svc]    |
     |                  |         |
     +--------+---------+         |
              |                   |
         [database]          [database]
         (user-db)           (admin-db)
```

Requirements:

1. `api-gateway` receives external traffic on port 443
2. `admin-panel` receives traffic only from a specific IP range (10.0.0.0/8) on port 443
3. `user-svc` and `order-svc` receive traffic only from `api-gateway` on port 8080
4. `user-svc` and `order-svc` can communicate with each other on port 8080
5. `user-db` only accepts traffic from `user-svc` and `order-svc` on port 5432
6. `admin-db` only accepts traffic from `admin-panel` on port 5432
7. All pods can resolve DNS
8. No other traffic is allowed

```bash
# Create the namespace
kubectl create namespace microservices

# Apply default deny
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: microservices
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
EOF

# Allow DNS for all pods
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: microservices
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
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

# 1. API Gateway: ingress from anywhere on 443, egress to user-svc and order-svc
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-gateway-ingress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      app: api-gateway
  policyTypes:
  - Ingress
  ingress:
  - ports:
    - protocol: TCP
      port: 443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-gateway-egress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      app: api-gateway
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          role: service
    ports:
    - protocol: TCP
      port: 8080
EOF

# 2. Admin Panel: ingress from internal network only on 443
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: admin-panel-ingress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      app: admin-panel
  policyTypes:
  - Ingress
  ingress:
  - from:
    - ipBlock:
        cidr: 10.0.0.0/8
    ports:
    - protocol: TCP
      port: 443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: admin-panel-egress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      app: admin-panel
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: admin-db
    ports:
    - protocol: TCP
      port: 5432
EOF

# 3. User and Order services: ingress from api-gateway, can talk to each other
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: services-ingress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      role: service
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: api-gateway
    ports:
    - protocol: TCP
      port: 8080
  - from:
    - podSelector:
        matchLabels:
          role: service
    ports:
    - protocol: TCP
      port: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: services-egress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      role: service
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          role: service
    ports:
    - protocol: TCP
      port: 8080
  - to:
    - podSelector:
        matchLabels:
          app: user-db
    ports:
    - protocol: TCP
      port: 5432
EOF

# 4. User DB: ingress from services only
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: user-db-ingress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      app: user-db
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          role: service
    ports:
    - protocol: TCP
      port: 5432
EOF

# 5. Admin DB: ingress from admin-panel only
cat <<'EOF' | kubectl apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: admin-db-ingress
  namespace: microservices
spec:
  podSelector:
    matchLabels:
      app: admin-db
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: admin-panel
    ports:
    - protocol: TCP
      port: 5432
EOF

echo "=== All microservices network policies applied ==="
kubectl get networkpolicies -n microservices
```

**Expected Output:**

```
=== All microservices network policies applied ===
NAME                    POD-SELECTOR        AGE
admin-db-ingress        app=admin-db        1s
admin-panel-egress      app=admin-panel     1s
admin-panel-ingress     app=admin-panel     1s
allow-dns               <none>              5s
api-gateway-egress      app=api-gateway     3s
api-gateway-ingress     app=api-gateway     3s
default-deny-all        <none>              6s
services-egress         role=service        2s
services-ingress        role=service        2s
user-db-ingress         app=user-db         1s
```

**Your task:** Deploy test pods with the appropriate labels and verify all traffic paths work correctly according to the architecture diagram.

---

## Cleanup

```bash
# Delete namespaces
kubectl delete namespace webapp external microservices --ignore-not-found

# Delete the kind cluster
kind delete cluster --name netpol-lab

# Remove temporary files
rm -f /tmp/kind-netpol-lab.yaml
```

---

## Summary

In this lab, you implemented comprehensive network segmentation:

| Topic                   | What You Did                                                        |
|-------------------------|---------------------------------------------------------------------|
| Multi-Tier Deployment   | Deployed frontend, backend, and database tiers with services        |
| Default Deny            | Blocked all traffic by default with a deny-all policy               |
| DNS Egress              | Allowed DNS resolution while blocking other egress                  |
| Ingress Policies        | Controlled which pods can receive traffic and from which sources    |
| Egress Policies         | Controlled which pods can send traffic and to which destinations    |
| Traffic Verification    | Tested all communication paths to confirm policies work             |
| Microservices Design    | Designed a complete policy set for a complex microservices app      |

Key takeaways:

- **Default deny** is the foundation of network security in Kubernetes
- **Network policies are additive** -- you start with deny-all and add specific allow rules
- **Both ingress and egress** must be allowed for traffic to flow between two pods
- **DNS (port 53)** must be explicitly allowed when using default-deny egress policies
- **Labels are the selectors** -- consistent labeling strategy is critical for policy design
- Network policies operate at **Layer 3/4** (IP and port), not Layer 7 (HTTP paths, headers)
- Network policies require a **CNI that supports them** (Calico, Cilium, Weave Net) -- not all CNIs enforce policies

---

## Solutions

<details>
<summary>Network Policy Design Principles</summary>

When designing network policies for any application, follow these principles:

1. **Start with default deny**: Always begin by blocking all traffic, then selectively allow

2. **Allow DNS first**: Without DNS, services cannot discover each other by name

3. **Follow the data flow**: Map out how data flows through your application and create policies that match

4. **Use labels consistently**: Design a labeling scheme before writing policies
   - `tier: frontend/backend/database` for architecture layers
   - `role: service/gateway/cache` for functional roles
   - `app: <name>` for specific applications

5. **Minimize port exposure**: Only allow the specific ports each service needs

6. **Consider both directions**: For each communication path, create both an egress policy on the source and an ingress policy on the destination

7. **Test thoroughly**: Verify both allowed AND blocked paths after applying policies

8. **Document the architecture**: Keep a traffic flow diagram updated with your policies

</details>

<details>
<summary>Challenge: Microservices Verification Commands</summary>

To verify the microservices network policies, deploy test pods and run these commands:

```bash
# Deploy test pods
for app in api-gateway admin-panel user-svc order-svc user-db admin-db; do
  role=""
  if [ "$app" = "user-svc" ] || [ "$app" = "order-svc" ]; then
    role=",role=service"
  fi
  kubectl run $app -n microservices --image=nginx:1.27-alpine \
    --labels="app=$app$role" \
    --command -- sleep 3600
done

kubectl wait --for=condition=Ready pods --all -n microservices --timeout=60s

# Test expected allowed paths
echo "=== Allowed Paths ==="
# api-gateway -> user-svc
API_GW=$(kubectl get pod api-gateway -n microservices -o jsonpath='{.status.podIP}')
USER_SVC=$(kubectl get pod user-svc -n microservices -o jsonpath='{.status.podIP}')
ORDER_SVC=$(kubectl get pod order-svc -n microservices -o jsonpath='{.status.podIP}')
USER_DB=$(kubectl get pod user-db -n microservices -o jsonpath='{.status.podIP}')

kubectl exec api-gateway -n microservices -- wget -qO- --timeout=3 http://${USER_SVC}:8080 2>/dev/null && echo "api-gateway -> user-svc: OPEN" || echo "api-gateway -> user-svc: BLOCKED"
kubectl exec user-svc -n microservices -- wget -qO- --timeout=3 http://${ORDER_SVC}:8080 2>/dev/null && echo "user-svc -> order-svc: OPEN" || echo "user-svc -> order-svc: BLOCKED"
kubectl exec user-svc -n microservices -- wget -qO- --timeout=3 http://${USER_DB}:5432 2>/dev/null && echo "user-svc -> user-db: OPEN" || echo "user-svc -> user-db: BLOCKED"

echo ""
echo "=== Blocked Paths ==="
kubectl exec api-gateway -n microservices -- wget -qO- --timeout=3 http://${USER_DB}:5432 2>/dev/null && echo "api-gateway -> user-db: OPEN" || echo "api-gateway -> user-db: BLOCKED"
kubectl exec user-svc -n microservices -- wget -qO- --timeout=3 http://${API_GW}:443 2>/dev/null && echo "user-svc -> api-gateway: OPEN" || echo "user-svc -> api-gateway: BLOCKED"
```

</details>

<details>
<summary>Common Network Policy Mistakes</summary>

1. **Forgetting DNS egress**: Pods cannot resolve service names without DNS access. Always include a DNS egress policy when using default-deny.

2. **Missing egress OR ingress**: Traffic requires both the source's egress AND the destination's ingress to be allowed. A common mistake is only configuring one side.

3. **Using namespaceSelector without podSelector**: `namespaceSelector: {}` matches ALL namespaces. This is often more permissive than intended. Combine with `podSelector` for precision.

4. **AND vs OR in selectors**:

   ```yaml
   # This is AND - pod must match BOTH selectors
   ingress:
   - from:
     - namespaceSelector:
         matchLabels:
           env: prod
       podSelector:
         matchLabels:
           app: frontend

   # This is OR - pod matches EITHER selector
   ingress:
   - from:
     - namespaceSelector:
         matchLabels:
           env: prod
     - podSelector:
         matchLabels:
           app: frontend
   ```

   The difference is whether `namespaceSelector` and `podSelector` are in the same list item (AND) or separate list items (OR).

5. **Not testing blocked paths**: Always verify that unwanted traffic is actually blocked, not just that wanted traffic is allowed.

</details>
