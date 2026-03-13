# Lab 4.1: Kubernetes Threat Assessment and Modeling

## Objectives

By the end of this lab you will be able to:

- Map trust boundaries within a Kubernetes cluster
- Identify and document data flows between Kubernetes components
- Apply the STRIDE threat modeling framework to a sample application
- Document threats, risk ratings, and mitigations in a structured format

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- Basic familiarity with Kubernetes architecture
- A text editor for creating threat model documents

## Estimated Time

**40 minutes**

---

## Part 1: Set Up the Lab Environment

### Step 1 -- Create a kind cluster

```bash
cat <<'EOF' > /tmp/threat-model-cluster.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: threat-model-lab
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF

kind create cluster --config /tmp/threat-model-cluster.yaml
```

**Expected output:**

```
Creating cluster "threat-model-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-threat-model-lab"
```

### Step 2 -- Verify the cluster is ready

```bash
kubectl get nodes
```

**Expected output:**

```
NAME                             STATUS   ROLES           AGE   VERSION
threat-model-lab-control-plane   Ready    control-plane   60s   v1.30.0
threat-model-lab-worker          Ready    <none>          40s   v1.30.0
threat-model-lab-worker2         Ready    <none>          40s   v1.30.0
```

### Step 3 -- Deploy a sample multi-tier application

```bash
# Create a namespace for the sample app
kubectl create namespace sample-app

# Deploy a Redis backend
kubectl -n sample-app apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: redis
  labels:
    app: redis
    tier: backend
spec:
  replicas: 1
  selector:
    matchLabels:
      app: redis
  template:
    metadata:
      labels:
        app: redis
        tier: backend
    spec:
      containers:
        - name: redis
          image: redis:7-alpine
          ports:
            - containerPort: 6379
---
apiVersion: v1
kind: Service
metadata:
  name: redis
spec:
  selector:
    app: redis
  ports:
    - port: 6379
      targetPort: 6379
EOF

# Deploy a web frontend
kubectl -n sample-app apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-frontend
  labels:
    app: web-frontend
    tier: frontend
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web-frontend
  template:
    metadata:
      labels:
        app: web-frontend
        tier: frontend
    spec:
      containers:
        - name: nginx
          image: nginx:1.26-alpine
          ports:
            - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: web-frontend
spec:
  selector:
    app: web-frontend
  ports:
    - port: 80
      targetPort: 80
  type: ClusterIP
EOF

# Deploy an API service
kubectl -n sample-app apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-server
  labels:
    app: api-server
    tier: middleware
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api-server
  template:
    metadata:
      labels:
        app: api-server
        tier: middleware
    spec:
      containers:
        - name: api
          image: nginx:1.26-alpine
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: api-server
spec:
  selector:
    app: api-server
  ports:
    - port: 8080
      targetPort: 8080
EOF
```

### Step 4 -- Verify the deployment

```bash
kubectl -n sample-app get pods,svc
```

**Expected output:**

```
NAME                                READY   STATUS    RESTARTS   AGE
pod/api-server-5d8f7b6c4-abcde     1/1     Running   0          30s
pod/api-server-5d8f7b6c4-fghij     1/1     Running   0          30s
pod/redis-6b9c4d7f8-klmno          1/1     Running   0          45s
pod/web-frontend-7c8d9e0f1-pqrst   1/1     Running   0          35s
pod/web-frontend-7c8d9e0f1-uvwxy   1/1     Running   0          35s

NAME                   TYPE        CLUSTER-IP      EXTERNAL-IP   PORT(S)    AGE
service/api-server     ClusterIP   10.96.100.50    <none>        8080/TCP   30s
service/redis          ClusterIP   10.96.100.51    <none>        6379/TCP   45s
service/web-frontend   ClusterIP   10.96.100.52    <none>        80/TCP     35s
```

---

## Part 2: Map Trust Boundaries

A trust boundary is a line in an architecture diagram where the level of trust changes. Understanding these boundaries is the foundation of threat modeling.

### Exercise 2.1 -- Identify cluster trust boundaries

Run the following commands to gather information about the cluster's trust boundaries.

```bash
# Examine the control plane components
kubectl get pods -n kube-system -o wide
```

**Expected output:**

```
NAME                                                     READY   STATUS    RESTARTS   AGE   IP           NODE
coredns-7db6d8ff4d-xxxxx                                 1/1     Running   0          5m    10.244.0.3   threat-model-lab-control-plane
coredns-7db6d8ff4d-yyyyy                                 1/1     Running   0          5m    10.244.0.4   threat-model-lab-control-plane
etcd-threat-model-lab-control-plane                      1/1     Running   0          5m    172.18.0.4   threat-model-lab-control-plane
kindnet-aaaaa                                            1/1     Running   0          5m    172.18.0.4   threat-model-lab-control-plane
kindnet-bbbbb                                            1/1     Running   0          5m    172.18.0.2   threat-model-lab-worker
kindnet-ccccc                                            1/1     Running   0          5m    172.18.0.3   threat-model-lab-worker2
kube-apiserver-threat-model-lab-control-plane             1/1     Running   0          5m    172.18.0.4   threat-model-lab-control-plane
kube-controller-manager-threat-model-lab-control-plane    1/1     Running   0          5m    172.18.0.4   threat-model-lab-control-plane
kube-proxy-ddddd                                         1/1     Running   0          5m    172.18.0.4   threat-model-lab-control-plane
kube-proxy-eeeee                                         1/1     Running   0          5m    172.18.0.2   threat-model-lab-worker
kube-proxy-fffff                                         1/1     Running   0          5m    172.18.0.3   threat-model-lab-worker2
kube-scheduler-threat-model-lab-control-plane             1/1     Running   0          5m    172.18.0.4   threat-model-lab-control-plane
```

```bash
# Check the API server's authentication mechanisms
kubectl get --raw /api/v1 | python3 -m json.tool | head -20
```

```bash
# List namespaces to understand isolation boundaries
kubectl get namespaces
```

**Expected output:**

```
NAME                 STATUS   AGE
default              Active   6m
kube-node-lease      Active   6m
kube-public          Active   6m
kube-system          Active   6m
local-path-storage   Active   6m
sample-app           Active   3m
```

```bash
# Examine the default service accounts in different namespaces
kubectl get serviceaccounts --all-namespaces | head -15
```

### Exercise 2.2 -- Map the network boundaries

```bash
# Check the network plugin (CNI)
kubectl get pods -n kube-system -l app=kindnet -o wide
```

```bash
# Examine cluster CIDR ranges
kubectl cluster-info dump | grep -i -E "cluster-cidr|service-cluster-ip-range" | head -5
```

**Expected output (values may vary):**

```
"--cluster-cidr=10.244.0.0/16",
"--service-cluster-ip-range=10.96.0.0/16",
```

```bash
# Check if any NetworkPolicies exist
kubectl get networkpolicies --all-namespaces
```

**Expected output:**

```
No resources found
```

### Question 2.1

> Based on the information gathered, list at least five trust boundaries in this cluster. Think about the boundaries between:
>
> - External users and the cluster
> - The API server and other components
> - Different namespaces
> - Containers and the host
> - The pod network and service network

---

## Part 3: Identify Data Flows

### Exercise 3.1 -- Trace the kubectl to etcd data flow

```bash
# Observe the API server's listening configuration
kubectl get pods -n kube-system kube-apiserver-threat-model-lab-control-plane \
  -o jsonpath='{.spec.containers[0].command}' | tr ',' '\n'
```

**Expected output (partial):**

```
kube-apiserver
--advertise-address=172.18.0.4
--allow-privileged=true
--authorization-mode=Node,RBAC
--client-ca-file=/etc/kubernetes/pki/ca.crt
--enable-admission-plugins=NodeRestriction
--etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt
--etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt
--etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key
--etcd-servers=https://127.0.0.1:2379
--secure-port=6443
--service-cluster-ip-range=10.96.0.0/16
--tls-cert-file=/etc/kubernetes/pki/apiserver.crt
--tls-private-key-file=/etc/kubernetes/pki/apiserver-server.key
```

```bash
# Examine the etcd configuration
kubectl get pods -n kube-system etcd-threat-model-lab-control-plane \
  -o jsonpath='{.spec.containers[0].command}' | tr ',' '\n'
```

**Expected output (partial):**

```
etcd
--advertise-client-urls=https://172.18.0.4:2379
--cert-file=/etc/kubernetes/pki/etcd/server.crt
--client-cert-auth=true
--data-dir=/var/lib/etcd
--key-file=/etc/kubernetes/pki/etcd/server.key
--listen-client-urls=https://127.0.0.1:2379,https://172.18.0.4:2379
--peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt
--peer-client-cert-auth=true
--peer-key-file=/etc/kubernetes/pki/etcd/peer.key
--trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
```

### Exercise 3.2 -- Trace a pod creation data flow

Create a pod and observe the events to understand the flow from request to running container.

```bash
# Create a simple pod and watch events
kubectl -n sample-app run trace-pod --image=busybox:1.36 --command -- sleep 3600

# Examine the events to trace the data flow
kubectl -n sample-app describe pod trace-pod | grep -A 30 "Events:"
```

**Expected output:**

```
Events:
  Type    Reason     Age   From               Message
  ----    ------     ----  ----               -------
  Normal  Scheduled  20s   default-scheduler  Successfully assigned sample-app/trace-pod to threat-model-lab-worker
  Normal  Pulling    19s   kubelet            Pulling image "busybox:1.36"
  Normal  Pulled     15s   kubelet            Successfully pulled image "busybox:1.36" in 4s
  Normal  Created    15s   kubelet            Created container trace-pod
  Normal  Started    15s   kubelet            Started container trace-pod
```

### Exercise 3.3 -- Document service-to-service data flows

```bash
# Verify DNS resolution within the cluster
kubectl -n sample-app exec trace-pod -- nslookup redis.sample-app.svc.cluster.local
```

**Expected output:**

```
Server:    10.96.0.10
Address 1: 10.96.0.10 kube-dns.kube-system.svc.cluster.local

Name:      redis.sample-app.svc.cluster.local
Address 1: 10.96.100.51 redis.sample-app.svc.cluster.local
```

```bash
# Test connectivity from frontend to API server
kubectl -n sample-app exec trace-pod -- wget -q -O- --timeout=3 http://api-server.sample-app.svc.cluster.local:8080 2>&1 | head -5
```

```bash
# Test connectivity from the trace pod to Redis
kubectl -n sample-app exec trace-pod -- nc -zv redis.sample-app.svc.cluster.local 6379
```

**Expected output:**

```
redis.sample-app.svc.cluster.local (10.96.100.51:6379) open
```

### Question 3.1

> Document the complete data flow for a user request that goes:
> External User -> web-frontend -> api-server -> redis
>
> For each hop, note:
>
> 1. The protocol used
> 2. Whether the connection is encrypted
> 3. How authentication is handled (if at all)

---

## Part 4: Apply STRIDE to the Sample Application

STRIDE stands for: **S**poofing, **T**ampering, **R**epudiation, **I**nformation Disclosure, **D**enial of Service, **E**levation of Privilege.

### Exercise 4.1 -- Analyze the application for STRIDE threats

First, examine the security posture of the current deployment.

```bash
# Check if pods are running as root
kubectl -n sample-app get pods -o jsonpath='{range .items[*]}{.metadata.name}: securityContext={.spec.containers[0].securityContext}{"\n"}{end}'
```

**Expected output:**

```
api-server-5d8f7b6c4-abcde: securityContext=
api-server-5d8f7b6c4-fghij: securityContext=
redis-6b9c4d7f8-klmno: securityContext=
trace-pod: securityContext=
web-frontend-7c8d9e0f1-pqrst: securityContext=
web-frontend-7c8d9e0f1-uvwxy: securityContext=
```

> Note: Empty `securityContext` means no restrictions are applied -- containers may be running as root.

```bash
# Check for ServiceAccount tokens mounted in pods
kubectl -n sample-app get pod redis-$(kubectl -n sample-app get pods -l app=redis -o jsonpath='{.items[0].metadata.name}' | cut -d'-' -f2-) -o jsonpath='{.spec.containers[0].volumeMounts}' 2>/dev/null || \
kubectl -n sample-app get pods -l app=redis -o jsonpath='{.items[0].spec.containers[0].volumeMounts}' | python3 -m json.tool
```

```bash
# Simpler approach -- check automountServiceAccountToken setting
kubectl -n sample-app get pods -l app=redis -o jsonpath='{.items[0].spec.automountServiceAccountToken}'
```

If the output is empty, the default value (`true`) applies, which means the ServiceAccount token is mounted.

```bash
# Check for Network Policies in the sample-app namespace
kubectl -n sample-app get networkpolicies
```

**Expected output:**

```
No resources found in sample-app namespace.
```

```bash
# Check resource limits
kubectl -n sample-app get pods -o jsonpath='{range .items[*]}{.metadata.name}: resources={.spec.containers[0].resources}{"\n"}{end}'
```

**Expected output:**

```
api-server-5d8f7b6c4-abcde: resources=
api-server-5d8f7b6c4-fghij: resources=
redis-6b9c4d7f8-klmno: resources=
trace-pod: resources=
web-frontend-7c8d9e0f1-pqrst: resources=
web-frontend-7c8d9e0f1-uvwxy: resources=
```

### Exercise 4.2 -- Create a STRIDE threat table

Based on your analysis, fill out the following table. Here is a starter -- extend it with your findings.

```
| STRIDE Category         | Threat Description                                   | Component Affected | Severity | Mitigation                                    |
|-------------------------|------------------------------------------------------|--------------------|----------|-----------------------------------------------|
| Spoofing                | No auth between services; any pod can call redis     | redis              | High     | Use NetworkPolicy + mutual TLS                |
| Spoofing                | ServiceAccount tokens auto-mounted                   | All pods           | Medium   | Set automountServiceAccountToken: false        |
| Tampering               | No integrity checks on data between services         | api-server, redis  | High     | Enable TLS between services                   |
| Repudiation             | No audit logging for application-level events        | All services       | Medium   | Implement application audit logging            |
| Information Disclosure  | Containers run as root, can read host files if mount | All pods           | High     | Set runAsNonRoot: true, drop capabilities     |
| Information Disclosure  | No NetworkPolicy allows any pod to reach any service | All pods           | High     | Implement least-privilege NetworkPolicies      |
| Denial of Service       | No resource limits set on containers                 | All pods           | High     | Set CPU/memory requests and limits             |
| Elevation of Privilege  | No securityContext restrictions on pods              | All pods           | High     | Apply Pod Security Standards (restricted)      |
```

### Question 4.1

> For each component (web-frontend, api-server, redis), identify at least one threat from every STRIDE category. Consider what an attacker could do if they compromised that component.

---

## Part 5: Document Threats and Mitigations

### Exercise 5.1 -- Apply mitigations and verify

Apply mitigations for the identified threats.

```bash
# Create a NetworkPolicy to restrict traffic
kubectl -n sample-app apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-api
spec:
  podSelector:
    matchLabels:
      app: api-server
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web-frontend
      ports:
        - protocol: TCP
          port: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-api-to-redis
spec:
  podSelector:
    matchLabels:
      app: redis
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api-server
      ports:
        - protocol: TCP
          port: 6379
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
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
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-egress-to-api
spec:
  podSelector:
    matchLabels:
      app: web-frontend
  policyTypes:
    - Egress
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: api-server
      ports:
        - protocol: TCP
          port: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-api-egress-to-redis
spec:
  podSelector:
    matchLabels:
      app: api-server
  policyTypes:
    - Egress
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: redis
      ports:
        - protocol: TCP
          port: 6379
EOF
```

```bash
# Verify the NetworkPolicies
kubectl -n sample-app get networkpolicies
```

**Expected output:**

```
NAME                          POD-SELECTOR       AGE
allow-api-egress-to-redis     app=api-server     5s
allow-api-to-redis            app=redis          5s
allow-dns-egress              <none>             5s
allow-frontend-egress-to-api  app=web-frontend   5s
allow-frontend-to-api         app=api-server     5s
deny-all                      <none>             5s
```

### Exercise 5.2 -- Harden pod security contexts

```bash
# Patch the redis deployment with a hardened security context
kubectl -n sample-app patch deployment redis --type=json -p='[
  {
    "op": "add",
    "path": "/spec/template/spec/containers/0/securityContext",
    "value": {
      "runAsNonRoot": true,
      "runAsUser": 999,
      "readOnlyRootFilesystem": false,
      "allowPrivilegeEscalation": false,
      "capabilities": {
        "drop": ["ALL"]
      }
    }
  },
  {
    "op": "add",
    "path": "/spec/template/spec/automountServiceAccountToken",
    "value": false
  },
  {
    "op": "add",
    "path": "/spec/template/spec/containers/0/resources",
    "value": {
      "requests": {
        "cpu": "100m",
        "memory": "128Mi"
      },
      "limits": {
        "cpu": "250m",
        "memory": "256Mi"
      }
    }
  }
]'
```

```bash
# Wait for the rollout and verify the new pod's security context
kubectl -n sample-app rollout status deployment/redis --timeout=60s
kubectl -n sample-app get pods -l app=redis -o jsonpath='{.items[0].spec.containers[0].securityContext}' | python3 -m json.tool
```

**Expected output:**

```json
{
    "runAsNonRoot": true,
    "runAsUser": 999,
    "readOnlyRootFilesystem": false,
    "allowPrivilegeEscalation": false,
    "capabilities": {
        "drop": [
            "ALL"
        ]
    }
}
```

### Question 5.1

> After applying the NetworkPolicies and hardened security contexts, which STRIDE threats from your table in Exercise 4.2 have been mitigated? Which threats still remain? What additional mitigations would you recommend?

---

## Challenge Exercise

### Create a Threat Model for a Payment Processing Application

You are tasked with threat-modeling a payment processing application running on Kubernetes. The application has the following components:

- **Payment Gateway** -- receives payment requests from external clients over HTTPS
- **Payment Processor** -- validates and processes payment transactions
- **Transaction Database** -- PostgreSQL database storing transaction records
- **Notification Service** -- sends email/SMS confirmations
- **Audit Logger** -- records all payment events for compliance

Requirements:

1. Create the Kubernetes manifests for all five components (Deployments and Services).
2. Identify at least three trust boundaries.
3. Document all data flows between components.
4. Apply STRIDE to each component and create a complete threat table.
5. Apply mitigations including:
   - NetworkPolicies that implement least privilege
   - Hardened security contexts for all pods
   - Resource limits on all containers
   - Disabled ServiceAccount token auto-mounting where not needed
6. Verify your mitigations are effective.

<details>
<summary>Hint</summary>

Start by sketching the architecture:

```
External Client
      |
      v (HTTPS, port 443)
Payment Gateway  -->  Payment Processor  -->  Transaction DB
      |                     |
      v                     v
Notification Service    Audit Logger
```

Key trust boundaries:

- External network to cluster (ingress)
- Frontend tier to processing tier
- Processing tier to data tier

Think about PCI DSS requirements:

- Encrypt cardholder data in transit
- Restrict access on a need-to-know basis
- Track and monitor all access to network resources and cardholder data

</details>

<details>
<summary>Solution</summary>

```bash
# Create the namespace
kubectl create namespace payment-app

# Deploy all components
kubectl -n payment-app apply -f - <<'EOF'
# --- Payment Gateway ---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-gateway
  labels:
    app: payment-gateway
    tier: frontend
spec:
  replicas: 2
  selector:
    matchLabels:
      app: payment-gateway
  template:
    metadata:
      labels:
        app: payment-gateway
        tier: frontend
    spec:
      automountServiceAccountToken: false
      containers:
        - name: gateway
          image: nginx:1.26-alpine
          ports:
            - containerPort: 443
          securityContext:
            runAsNonRoot: true
            runAsUser: 101
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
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
---
apiVersion: v1
kind: Service
metadata:
  name: payment-gateway
spec:
  selector:
    app: payment-gateway
  ports:
    - port: 443
      targetPort: 443
---
# --- Payment Processor ---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-processor
  labels:
    app: payment-processor
    tier: processing
spec:
  replicas: 2
  selector:
    matchLabels:
      app: payment-processor
  template:
    metadata:
      labels:
        app: payment-processor
        tier: processing
    spec:
      automountServiceAccountToken: false
      containers:
        - name: processor
          image: nginx:1.26-alpine
          ports:
            - containerPort: 8080
          securityContext:
            runAsNonRoot: true
            runAsUser: 101
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 200m
              memory: 256Mi
            limits:
              cpu: 1000m
              memory: 512Mi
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
---
apiVersion: v1
kind: Service
metadata:
  name: payment-processor
spec:
  selector:
    app: payment-processor
  ports:
    - port: 8080
      targetPort: 8080
---
# --- Transaction Database ---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: transaction-db
  labels:
    app: transaction-db
    tier: data
spec:
  replicas: 1
  selector:
    matchLabels:
      app: transaction-db
  template:
    metadata:
      labels:
        app: transaction-db
        tier: data
    spec:
      automountServiceAccountToken: false
      containers:
        - name: postgres
          image: postgres:16-alpine
          ports:
            - containerPort: 5432
          env:
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: db-credentials
                  key: password
          securityContext:
            runAsNonRoot: true
            runAsUser: 70
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 200m
              memory: 256Mi
            limits:
              cpu: 500m
              memory: 512Mi
---
apiVersion: v1
kind: Service
metadata:
  name: transaction-db
spec:
  selector:
    app: transaction-db
  ports:
    - port: 5432
      targetPort: 5432
---
# --- Notification Service ---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: notification-service
  labels:
    app: notification-service
    tier: processing
spec:
  replicas: 1
  selector:
    matchLabels:
      app: notification-service
  template:
    metadata:
      labels:
        app: notification-service
        tier: processing
    spec:
      automountServiceAccountToken: false
      containers:
        - name: notifier
          image: nginx:1.26-alpine
          ports:
            - containerPort: 8081
          securityContext:
            runAsNonRoot: true
            runAsUser: 101
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 50m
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
---
apiVersion: v1
kind: Service
metadata:
  name: notification-service
spec:
  selector:
    app: notification-service
  ports:
    - port: 8081
      targetPort: 8081
---
# --- Audit Logger ---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: audit-logger
  labels:
    app: audit-logger
    tier: processing
spec:
  replicas: 1
  selector:
    matchLabels:
      app: audit-logger
  template:
    metadata:
      labels:
        app: audit-logger
        tier: processing
    spec:
      automountServiceAccountToken: false
      containers:
        - name: logger
          image: nginx:1.26-alpine
          ports:
            - containerPort: 8082
          securityContext:
            runAsNonRoot: true
            runAsUser: 101
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 50m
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
---
apiVersion: v1
kind: Service
metadata:
  name: audit-logger
spec:
  selector:
    app: audit-logger
  ports:
    - port: 8082
      targetPort: 8082
EOF

# Create the database secret
kubectl -n payment-app create secret generic db-credentials \
  --from-literal=password='S3cureP@ssw0rd!'

# Apply NetworkPolicies
kubectl -n payment-app apply -f - <<'EOF'
# Default deny all
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
# DNS egress for all pods
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
# Gateway can receive external traffic and talk to processor
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: payment-gateway-policy
spec:
  podSelector:
    matchLabels:
      app: payment-gateway
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - ports:
        - port: 443
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: payment-processor
      ports:
        - port: 8080
    - to:
        - podSelector:
            matchLabels:
              app: notification-service
      ports:
        - port: 8081
---
# Processor can receive from gateway and talk to DB and audit logger
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: payment-processor-policy
spec:
  podSelector:
    matchLabels:
      app: payment-processor
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: payment-gateway
      ports:
        - port: 8080
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: transaction-db
      ports:
        - port: 5432
    - to:
        - podSelector:
            matchLabels:
              app: audit-logger
      ports:
        - port: 8082
---
# Database only accepts from processor
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: transaction-db-policy
spec:
  podSelector:
    matchLabels:
      app: transaction-db
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: payment-processor
      ports:
        - port: 5432
---
# Notification service only accepts from gateway
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: notification-service-policy
spec:
  podSelector:
    matchLabels:
      app: notification-service
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: payment-gateway
      ports:
        - port: 8081
  egress:
    - ports:
        - port: 587
        - port: 443
---
# Audit logger only accepts from processor
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: audit-logger-policy
spec:
  podSelector:
    matchLabels:
      app: audit-logger
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: payment-processor
      ports:
        - port: 8082
EOF

# Verify everything
kubectl -n payment-app get pods,svc,netpol
```

**STRIDE Threat Table for Payment Application:**

```
| STRIDE Category        | Component              | Threat                                         | Mitigation Applied                          |
|------------------------|------------------------|-------------------------------------------------|---------------------------------------------|
| Spoofing               | Payment Gateway        | Attacker impersonates legitimate client          | TLS termination, client certificates         |
| Spoofing               | Payment Processor      | Unauthorized pod sends requests to processor     | NetworkPolicy restricts ingress to gateway   |
| Tampering              | Transaction DB         | Unauthorized modification of transaction records | NetworkPolicy + DB auth + read-only FS       |
| Tampering              | Network traffic        | Man-in-the-middle between services               | mTLS between services (service mesh)         |
| Repudiation            | All components         | User denies making a transaction                 | Audit logger records all payment events      |
| Information Disclosure | Transaction DB         | Credential leakage                               | Secrets stored in K8s Secret, not env vars   |
| Information Disclosure | Pod ServiceAccount     | Token used to access API server                  | automountServiceAccountToken: false          |
| Denial of Service      | Payment Gateway        | Resource exhaustion attack                       | Resource limits set on all containers        |
| Denial of Service      | Payment Processor      | Processing overload                              | Resource limits + horizontal pod autoscaler  |
| Elevation of Privilege | All containers         | Container breakout to host                       | runAsNonRoot, drop ALL capabilities          |
| Elevation of Privilege | All containers         | Privilege escalation within container            | allowPrivilegeEscalation: false              |
```

</details>

---

## Cleanup

```bash
# Delete the kind cluster
kind delete cluster --name threat-model-lab
```

**Expected output:**

```
Deleting cluster "threat-model-lab" ...
Deleted nodes: ["threat-model-lab-control-plane" "threat-model-lab-worker" "threat-model-lab-worker2"]
```

---

## Summary

In this lab you learned how to:

- **Map trust boundaries** in a Kubernetes cluster, including the boundaries between external clients, the API server, etcd, namespaces, and container/host separation
- **Trace data flows** through the cluster, from kubectl commands through the API server to etcd, and between application services
- **Apply the STRIDE framework** to systematically identify threats across all six categories (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
- **Document and mitigate threats** using Kubernetes-native controls such as NetworkPolicies, security contexts, resource limits, and ServiceAccount restrictions

These threat modeling skills are essential for the KCSA exam and for securing real-world Kubernetes deployments. Threat modeling should be performed early in the design phase and revisited whenever the architecture changes.
