# Container Networking Security

## Overview

Kubernetes networking follows a **flat network model** where every pod can communicate with every other pod by default, without NAT. While this simplifies application communication, it creates a significant security challenge: any compromised pod can potentially reach any other pod in the cluster. Securing container networking requires understanding the **Container Network Interface (CNI)** plugin ecosystem, implementing **network policies** for segmentation, enabling **pod-to-pod encryption**, and securing DNS and ingress traffic.

Networking security is a cross-cutting concern that affects every workload in the cluster. The choice of CNI plugin determines what security features are available, from basic network policies to advanced L7 filtering, transparent encryption, and deep observability.

## Key Topics

### Kubernetes Networking Model

The Kubernetes networking model has three fundamental requirements:

1. **Pod-to-pod**: Every pod can communicate with every other pod without NAT.
2. **Pod-to-service**: Pods can reach Services via ClusterIP.
3. **External-to-service**: External traffic reaches pods via NodePort, LoadBalancer, or Ingress.

```
+------------------+          +------------------+
|  Node 1          |          |  Node 2          |
|                  |          |                  |
| +------+ +------+|          |+------+ +------+ |
| | Pod A| | Pod B||          || Pod C| | Pod D| |
| |10.244| |10.244||          ||10.244| |10.244| |
| |.1.2  | |.1.3  ||          ||.2.2  | |.2.3  | |
| +------+ +------+|          |+------+ +------+ |
|                  |          |                  |
| [CNI Plugin]     |          | [CNI Plugin]     |
+--------+---------+          +--------+---------+
         |                             |
         +--------[ Network ]----------+
                  (flat, no NAT)
```

**Security implication**: By default, there is **no network segmentation**. Pod A can talk to Pod D across nodes without restriction. This is the opposite of a zero-trust model.

### CNI Plugins and Security Features

The **Container Network Interface (CNI)** defines how networking is configured for containers. The CNI plugin you choose determines the security features available to your cluster.

#### Calico

```yaml
# Calico NetworkPolicy (extends Kubernetes NetworkPolicy)
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: deny-all-except-dns
  namespace: production
spec:
  selector: app == 'web'
  ingress:
  - action: Allow
    source:
      selector: app == 'frontend'
  egress:
  - action: Allow
    destination:
      selector: app == 'backend'
  - action: Allow
    protocol: UDP
    destination:
      ports:
      - 53      # Allow DNS
```

| Feature | Support |
|---------|---------|
| Kubernetes NetworkPolicy | Full support |
| Global network policies | Yes (cluster-wide, not just namespace) |
| Host endpoint policies | Yes (protect the node itself) |
| L7 policies | Limited (with Envoy integration) |
| Encryption | WireGuard |
| IPAM | Yes |

#### Cilium

```yaml
# Cilium CiliumNetworkPolicy (L3/L4 + L7 support)
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: l7-policy
  namespace: production
spec:
  endpointSelector:
    matchLabels:
      app: api-server
  ingress:
  - fromEndpoints:
    - matchLabels:
        app: frontend
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
      rules:
        http:
        - method: GET            # L7: Only allow GET requests
          path: "/api/v1/.*"     # L7: Only to specific paths
```

| Feature | Support |
|---------|---------|
| Kubernetes NetworkPolicy | Full support |
| L7 policies (HTTP, gRPC, Kafka) | Yes (identity-aware) |
| DNS-based policies | Yes |
| Encryption | WireGuard and IPsec |
| eBPF-based | Yes (no iptables/kube-proxy needed) |
| Observability | Hubble (flow logs, service map) |
| Mutual authentication | SPIFFE-based identity |

#### Weave Net

| Feature | Support |
|---------|---------|
| Kubernetes NetworkPolicy | Full support |
| Encryption | IPsec (sleeve mode) |
| Simplicity | Easy to set up |
| L7 policies | No |

### Network Policies

**NetworkPolicy** resources control traffic flow between pods. Without any NetworkPolicy, all traffic is allowed (default-allow).

#### Default Deny All Traffic

```yaml
# Deny all ingress traffic to pods in a namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}           # Applies to ALL pods in the namespace
  policyTypes:
  - Ingress                 # Block all incoming traffic
---
# Deny all egress traffic from pods in a namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress                  # Block all outgoing traffic
---
# Deny ALL traffic (both ingress and egress)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
```

**Important**: Network policies are **additive** -- you cannot create a policy that overrides another. Start with a default-deny policy, then add specific allow policies.

#### Allow Specific Traffic

```yaml
# Allow frontend pods to reach backend pods on port 8080
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-backend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend              # Apply to backend pods
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend         # Allow from frontend pods
    - namespaceSelector:
        matchLabels:
          env: production       # In the production namespace
    ports:
    - protocol: TCP
      port: 8080
```

```yaml
# Allow DNS egress (almost always needed with default-deny egress)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector: {}    # Any namespace
      podSelector:
        matchLabels:
          k8s-app: kube-dns    # Only to CoreDNS pods
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
```

#### Network Policy Selectors

```yaml
# Combine selectors with AND/OR logic
ingress:
- from:
  # OR: traffic from pods with label app=frontend OR from namespace env=staging
  - podSelector:
      matchLabels:
        app: frontend
  - namespaceSelector:
      matchLabels:
        env: staging

- from:
  # AND: traffic from pods with label app=api IN namespaces labeled env=production
  - podSelector:
      matchLabels:
        app: api
    namespaceSelector:
      matchLabels:
        env: production
```

- Items in the **same `from` array element** (same `-`) are ANDed together.
- **Separate `from` array elements** (separate `-`) are ORed.
- This distinction is critical for the exam and commonly misunderstood.

### Pod-to-Pod Encryption

By default, pod-to-pod traffic is **unencrypted**. CNI plugins can enable transparent encryption.

#### WireGuard Encryption

```bash
# Enable WireGuard encryption in Cilium
cilium install --set encryption.enabled=true --set encryption.type=wireguard
```

```yaml
# Calico WireGuard encryption
apiVersion: projectcalico.org/v3
kind: FelixConfiguration
metadata:
  name: default
spec:
  wireguardEnabled: true
  wireguardEnabledV6: true
```

| Aspect | WireGuard | IPsec |
|--------|-----------|-------|
| Performance | Faster (modern crypto) | Slower (older protocol) |
| Kernel support | Built into Linux 5.6+ | Long-standing kernel support |
| Configuration | Simpler | More complex |
| Key management | Automatic (Cilium/Calico) | Requires IKE daemon |
| Overhead | Lower | Higher |

#### IPsec Encryption

```bash
# Enable IPsec encryption in Cilium
cilium install --set encryption.enabled=true --set encryption.type=ipsec
```

### Network Segmentation

Network segmentation limits the blast radius of a compromise.

```
+--------------------------------------------------------------+
|  Kubernetes Cluster                                          |
|                                                              |
|  +------------------+  +------------------+  +-------------+ |
|  | Namespace:       |  | Namespace:       |  | Namespace:  | |
|  | frontend         |  | backend          |  | database    | |
|  |                  |  |                  |  |             | |
|  | [web pods]       |  | [api pods]       |  | [db pods]   | |
|  |                  |  |                  |  |             | |
|  | Policy: Allow    |  | Policy: Allow    |  | Policy:     | |
|  | ingress from     |  | ingress from     |  | Allow only  | |
|  | external only    |  | frontend only    |  | from backend| |
|  +------------------+  +------------------+  +-------------+ |
|                                                              |
|  Traffic flow: External -> frontend -> backend -> database   |
|  No direct: External -> database (BLOCKED)                   |
+--------------------------------------------------------------+
```

**Segmentation strategies:**

- **Namespace isolation**: Use default-deny per namespace, allow only necessary cross-namespace traffic.
- **Tier-based segmentation**: Frontend, backend, database tiers with strict ingress/egress rules.
- **Zero-trust approach**: Deny everything by default, explicitly allow each required communication path.

### DNS Security

**CoreDNS** is the default DNS server in Kubernetes. It resolves Service names to ClusterIPs.

```
Pod -> CoreDNS -> Service IP
       (kube-system namespace)
```

**DNS security concerns:**

| Threat | Description | Mitigation |
|--------|-------------|------------|
| DNS spoofing | Attacker returns malicious DNS responses | DNSSEC, restrict DNS egress |
| DNS exfiltration | Data smuggled out via DNS queries | Monitor DNS queries, limit external DNS |
| Service discovery abuse | Compromised pod enumerates all services | Network policies on DNS access |
| DNS amplification | DNS used for DDoS attacks | Rate limiting on CoreDNS |

```yaml
# Restrict DNS access to only CoreDNS (prevent external DNS resolution)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: restrict-dns
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
```

### Ingress Security

**Ingress** controllers manage external HTTP/HTTPS access to services.

```yaml
# Secure Ingress with TLS
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: secure-ingress
  namespace: production
  annotations:
    # Rate limiting (NGINX ingress)
    nginx.ingress.kubernetes.io/limit-rps: "10"
    # Force HTTPS redirect
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    # Enable HSTS
    nginx.ingress.kubernetes.io/hsts: "true"
    # ModSecurity WAF (if supported)
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
spec:
  ingressClassName: nginx
  tls:
  - hosts:
    - app.example.com
    secretName: tls-secret        # TLS certificate stored as a Secret
  rules:
  - host: app.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: web-service
            port:
              number: 80
```

**Ingress security best practices:**

- **TLS termination**: Always use HTTPS; configure TLS certificates in Ingress resources.
- **Rate limiting**: Prevent abuse and DDoS with rate limiting annotations.
- **WAF integration**: Use ModSecurity or cloud WAFs for application-layer protection.
- **Authentication**: Add authentication at the ingress level (basic auth, OAuth2 proxy, mutual TLS).
- **Restrict paths**: Only expose necessary paths; block admin endpoints.
- **Network policies**: Ensure only the ingress controller can reach backend services.

## Practice Example

**Scenario:** Implement a zero-trust network architecture for a three-tier application (frontend, backend, database).

```yaml
# Step 1: Default deny all traffic in each namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: backend
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
---
# Step 2: Allow backend pods to receive traffic from frontend
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-from-frontend
  namespace: backend
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          tier: frontend
      podSelector:
        matchLabels:
          app: web
    ports:
    - protocol: TCP
      port: 8080
---
# Step 3: Allow backend pods to reach database
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-to-database
  namespace: backend
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          tier: database
      podSelector:
        matchLabels:
          app: postgres
    ports:
    - protocol: TCP
      port: 5432
  # Allow DNS resolution
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
```

```bash
# Step 4: Verify policies are applied
kubectl get networkpolicies -n backend

# Step 5: Test connectivity
# From frontend pod -> backend pod (should work)
kubectl exec -n frontend deploy/web -- curl -s http://api.backend.svc:8080/health

# From random pod -> backend pod (should be blocked)
kubectl exec -n default deploy/test -- curl -s --max-time 3 http://api.backend.svc:8080/health
# Expected: timeout (blocked by network policy)
```

## Key Points to Remember

- Kubernetes has a **flat network** by default -- every pod can talk to every other pod without restriction.
- **Network policies** are the primary mechanism for network segmentation -- always start with a **default-deny** policy.
- Network policies are **additive** (allow-only); you cannot create a deny rule that overrides an allow rule.
- The **CNI plugin** determines which security features are available -- Cilium provides L7 policies and eBPF, Calico provides global policies.
- **Pod-to-pod encryption** (WireGuard or IPsec) should be enabled for sensitive workloads -- traffic is unencrypted by default.
- **Ingress controllers** should enforce TLS, rate limiting, and optionally WAF rules for external traffic.
- **DNS egress** must be explicitly allowed when using default-deny egress policies -- pods need DNS to resolve service names.

## Study Resources

- [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Declare Network Policy](https://kubernetes.io/docs/tasks/administer-cluster/declare-network-policy/)
- [Cluster Networking](https://kubernetes.io/docs/concepts/cluster-administration/networking/)
- [Ingress](https://kubernetes.io/docs/concepts/services-networking/ingress/)
- [DNS for Services and Pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)
- [Cilium Documentation](https://docs.cilium.io/)
- [Calico Documentation](https://docs.tigera.io/calico/latest/about/)

## Hands-On Practice

- [Lab: Network Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
