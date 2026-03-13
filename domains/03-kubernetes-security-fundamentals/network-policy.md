# Network Policy

## Overview

Kubernetes NetworkPolicy is a resource that controls traffic flow between pods and between pods and external endpoints at the IP address and port level (OSI layers 3 and 4). By default, Kubernetes allows all pod-to-pod communication within a cluster. NetworkPolicies implement a **default-deny** or **allow-specific** model to restrict this open communication. A CNI plugin that supports NetworkPolicy enforcement (such as Calico, Cilium, or Weave Net) is required -- the default kubenet CNI does not enforce them.

## Key Topics

### NetworkPolicy Fundamentals

A NetworkPolicy is a **namespaced resource** that selects pods using label selectors and defines rules for allowed ingress (incoming) and egress (outgoing) traffic.

**Key principles:**

- NetworkPolicies are **additive** -- if multiple policies select the same pod, the union of all allowed traffic is permitted. There are no deny rules.
- If **no NetworkPolicy** selects a pod, all traffic to and from that pod is allowed (default allow).
- If **any NetworkPolicy** selects a pod, all traffic **not explicitly allowed** by at least one selecting policy is denied (implicit deny for the selected pod on the specified policy types).
- Policies are **applied per namespace** -- a NetworkPolicy in namespace A only selects pods in namespace A.

### NetworkPolicy Resource Structure

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: example-policy
  namespace: production
spec:
  # Which pods this policy applies to
  podSelector:
    matchLabels:
      app: webapp

  # Which traffic directions are restricted
  policyTypes:
    - Ingress
    - Egress

  # Allowed incoming traffic
  ingress:
    - from:
        - podSelector:          # Pods matching these labels (same namespace)
            matchLabels:
              role: frontend
        - namespaceSelector:    # Pods in namespaces matching these labels
            matchLabels:
              environment: production
        - ipBlock:              # CIDR ranges
            cidr: 10.0.0.0/8
            except:
              - 10.0.1.0/24
      ports:
        - protocol: TCP
          port: 8080
        - protocol: TCP
          port: 8443

  # Allowed outgoing traffic
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: database
      ports:
        - protocol: TCP
          port: 5432
```

### Selectors

#### podSelector

Selects which pods in the **current namespace** the policy applies to.

```yaml
spec:
  # Applies to pods with label app=webapp in this namespace
  podSelector:
    matchLabels:
      app: webapp

  # Empty selector applies to ALL pods in the namespace
  # podSelector: {}
```

#### podSelector (in rules)

In `ingress.from` or `egress.to`, selects source/destination pods within the **same namespace** as the NetworkPolicy.

```yaml
ingress:
  - from:
      # Allow from pods labeled role=frontend in the same namespace
      - podSelector:
          matchLabels:
            role: frontend
```

#### namespaceSelector

Selects pods in namespaces matching the label selector.

```yaml
ingress:
  - from:
      # Allow from any pod in namespaces labeled environment=production
      - namespaceSelector:
          matchLabels:
            environment: production
```

#### Combining podSelector and namespaceSelector

**This is a critical exam concept.** The behavior differs based on whether selectors are in the **same `from`/`to` item** or **separate items**.

```yaml
# SCENARIO A: AND logic (single item with both selectors)
# Allow from pods labeled role=frontend AND in namespaces labeled env=production
ingress:
  - from:
      - podSelector:
          matchLabels:
            role: frontend
        namespaceSelector:
          matchLabels:
            env: production

# SCENARIO B: OR logic (separate items)
# Allow from pods labeled role=frontend (same namespace)
# OR from any pod in namespaces labeled env=production
ingress:
  - from:
      - podSelector:
          matchLabels:
            role: frontend
      - namespaceSelector:
          matchLabels:
            env: production
```

**The difference between Scenario A and B is critical:**

- **Scenario A (AND):** One `from` entry with both selectors = traffic must match BOTH conditions
- **Scenario B (OR):** Two separate `from` entries = traffic must match EITHER condition

#### ipBlock

Selects traffic based on CIDR ranges. Used for external (non-pod) traffic.

```yaml
ingress:
  - from:
      - ipBlock:
          cidr: 192.168.1.0/24      # Allow this range
          except:
            - 192.168.1.100/32      # Except this specific IP
egress:
  - to:
      - ipBlock:
          cidr: 0.0.0.0/0           # Allow all external traffic
          except:
            - 10.0.0.0/8            # Except internal cluster range
            - 172.16.0.0/12
            - 192.168.0.0/16
```

### Default Deny Policies

The most important starting point for network security is a **default deny** policy.

#### Default Deny All Ingress

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}      # Selects ALL pods in the namespace
  policyTypes:
    - Ingress
  # No ingress rules = deny all ingress
```

#### Default Deny All Egress

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Egress
  # No egress rules = deny all egress
```

#### Default Deny All Traffic (Both Directions)

```yaml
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

#### Default Allow All (Explicit)

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-ingress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - {}               # Empty rule = allow all ingress
```

### Common Network Policy Patterns

#### Pattern 1: Web Application with Backend and Database

```yaml
# Frontend: allow ingress from internet, egress to backend
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-policy
  namespace: production
spec:
  podSelector:
    matchLabels:
      tier: frontend
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from: []            # Allow from anywhere (internet)
      ports:
        - protocol: TCP
          port: 443
  egress:
    - to:
        - podSelector:
            matchLabels:
              tier: backend
      ports:
        - protocol: TCP
          port: 8080
    # Allow DNS
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
# Backend: allow ingress from frontend, egress to database
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-policy
  namespace: production
spec:
  podSelector:
    matchLabels:
      tier: backend
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              tier: frontend
      ports:
        - protocol: TCP
          port: 8080
  egress:
    - to:
        - podSelector:
            matchLabels:
              tier: database
      ports:
        - protocol: TCP
          port: 5432
    # Allow DNS
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
# Database: allow ingress from backend only, no egress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: database-policy
  namespace: production
spec:
  podSelector:
    matchLabels:
      tier: database
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              tier: backend
      ports:
        - protocol: TCP
          port: 5432
  # No egress rules = deny all egress (database should not initiate connections)
```

#### Pattern 2: Cross-Namespace Communication

```yaml
# Allow monitoring namespace to scrape metrics from production namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-monitoring-scrape
  namespace: production
spec:
  podSelector:
    matchLabels:
      metrics: "true"
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              name: monitoring
          podSelector:
            matchLabels:
              app: prometheus
      ports:
        - protocol: TCP
          port: 9090
        - protocol: TCP
          port: 8080
```

#### Pattern 3: Deny External Egress (Allow Only Cluster-Internal)

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-external-egress
  namespace: production
spec:
  podSelector:
    matchLabels:
      network: internal-only
  policyTypes:
    - Egress
  egress:
    # Allow cluster-internal traffic (typical pod CIDR)
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
    # Allow DNS
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
```

#### Pattern 4: Allow Specific External API

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-external-api
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: payment-service
  policyTypes:
    - Egress
  egress:
    # Allow to payment gateway IP range
    - to:
        - ipBlock:
            cidr: 203.0.113.0/24
      ports:
        - protocol: TCP
          port: 443
    # Allow to internal services
    - to:
        - podSelector:
            matchLabels:
              tier: backend
    # Allow DNS
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
```

### Port Ranges

NetworkPolicy supports port ranges (Kubernetes v1.25+):

```yaml
ingress:
  - ports:
      - protocol: TCP
        port: 32000
        endPort: 32768    # Range from 32000 to 32768
```

### CNI Requirements

**NetworkPolicy enforcement requires a compatible CNI plugin.** The Kubernetes API accepts NetworkPolicy resources regardless of CNI, but they are only enforced if the CNI supports them.

| CNI Plugin | NetworkPolicy Support | Additional Features |
|-----------|----------------------|---------------------|
| **Calico** | Full support | GlobalNetworkPolicy, DNS-based rules, application layer policies |
| **Cilium** | Full support | L7 (HTTP/gRPC) policies, DNS-aware rules, identity-based policies |
| **Weave Net** | Full support | Basic L3/L4 enforcement |
| **Antrea** | Full support | Tiered policies, cluster-wide policies |
| **Flannel** | **No support** | Does not enforce NetworkPolicy |
| **kubenet** | **No support** | Default, basic CNI with no policy enforcement |

**Important:** If you apply a NetworkPolicy in a cluster using Flannel or kubenet, the policy resource will be created (stored in etcd) but will have **no effect** on traffic. This is a common misconfiguration.

### NetworkPolicy Limitations

- **L3/L4 only** -- standard NetworkPolicy operates at the network and transport layers (IP, port, protocol). It cannot filter based on HTTP headers, URLs, or application-layer content.
- **No explicit deny rules** -- policies are additive (allow only). You cannot create a rule that explicitly denies specific traffic.
- **No logging** -- standard NetworkPolicy does not provide logging of allowed or denied connections (some CNIs offer this as an extension).
- **No cluster-wide policies** -- standard NetworkPolicies are namespace-scoped. Cluster-wide policies require CNI-specific CRDs (e.g., Calico's `GlobalNetworkPolicy`).
- **DNS egress must be explicitly allowed** -- when using default deny egress, you must allow UDP/TCP port 53 or pods cannot resolve service names.

## Practice Example

**Scenario:** You are securing a three-tier application in the `ecommerce` namespace. The architecture is: internet -> ingress controller -> frontend -> backend API -> PostgreSQL database. You need to implement network policies that enforce strict traffic flow between tiers and allow monitoring from a separate namespace.

```yaml
# Step 1: Default deny all traffic in the namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: ecommerce
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
# Step 2: DNS egress for all pods (required for service discovery)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: ecommerce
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
# Step 3: Frontend policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-policy
  namespace: ecommerce
spec:
  podSelector:
    matchLabels:
      tier: frontend
  policyTypes:
    - Ingress
    - Egress
  ingress:
    # Allow from ingress controller namespace
    - from:
        - namespaceSelector:
            matchLabels:
              name: ingress-nginx
          podSelector:
            matchLabels:
              app.kubernetes.io/name: ingress-nginx
      ports:
        - protocol: TCP
          port: 8080
  egress:
    # Allow to backend
    - to:
        - podSelector:
            matchLabels:
              tier: backend
      ports:
        - protocol: TCP
          port: 3000
---
# Step 4: Backend API policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-policy
  namespace: ecommerce
spec:
  podSelector:
    matchLabels:
      tier: backend
  policyTypes:
    - Ingress
    - Egress
  ingress:
    # Allow from frontend
    - from:
        - podSelector:
            matchLabels:
              tier: frontend
      ports:
        - protocol: TCP
          port: 3000
  egress:
    # Allow to database
    - to:
        - podSelector:
            matchLabels:
              tier: database
      ports:
        - protocol: TCP
          port: 5432
    # Allow to external payment API
    - to:
        - ipBlock:
            cidr: 203.0.113.0/24
      ports:
        - protocol: TCP
          port: 443
---
# Step 5: Database policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: database-policy
  namespace: ecommerce
spec:
  podSelector:
    matchLabels:
      tier: database
  policyTypes:
    - Ingress
    - Egress
  ingress:
    # Allow from backend only
    - from:
        - podSelector:
            matchLabels:
              tier: backend
      ports:
        - protocol: TCP
          port: 5432
  # No egress rules (beyond DNS from the namespace-wide policy)
---
# Step 6: Allow Prometheus scraping from monitoring namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-monitoring
  namespace: ecommerce
spec:
  podSelector:
    matchLabels:
      metrics: "true"
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              name: monitoring
          podSelector:
            matchLabels:
              app: prometheus
      ports:
        - protocol: TCP
          port: 9090
```

```bash
# Verify policies are applied
kubectl get networkpolicies -n ecommerce

# Test connectivity (from a debug pod in the ecommerce namespace)
kubectl run test-pod --image=busybox -n ecommerce --rm -it -- \
  wget --timeout=3 -qO- http://frontend-svc:8080
# Should fail if test-pod is not labeled as an allowed source

# Describe a policy to verify its rules
kubectl describe networkpolicy frontend-policy -n ecommerce
```

## Key Points to Remember

1. **NetworkPolicies are additive (allow-only)** -- there are no deny rules. If no policy selects a pod, all traffic is allowed. Once any policy selects a pod, all non-explicitly-allowed traffic on the specified policyTypes is denied.

2. **Default deny is the essential starting point** -- create a default deny policy for both ingress and egress in every namespace that needs network isolation, then add specific allow rules.

3. **AND vs. OR selector logic** -- a single `from`/`to` entry with both `podSelector` AND `namespaceSelector` requires both to match (AND). Separate entries in the `from`/`to` list are evaluated as OR.

4. **CNI must support NetworkPolicy** -- Calico, Cilium, and Weave Net enforce policies. Flannel and kubenet do NOT. Policies created without a compatible CNI are stored but have no effect.

5. **Always allow DNS egress** -- when using default deny egress, pods cannot resolve service names without explicit DNS (UDP/TCP port 53) egress rules.

6. **NetworkPolicies are namespace-scoped** -- they only select pods within their own namespace. For cluster-wide policies, use CNI-specific CRDs like Calico's `GlobalNetworkPolicy`.

7. **Standard NetworkPolicy is L3/L4 only** -- it controls traffic based on IP addresses, ports, and protocols. For L7 (HTTP, gRPC) filtering, use a service mesh or CNI extensions like Cilium's CiliumNetworkPolicy.

## Study Resources

- [Network Policies - Official Documentation](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Declare Network Policy](https://kubernetes.io/docs/tasks/administer-cluster/declare-network-policy/)
- [Network Policy Recipes](https://github.com/ahmetb/kubernetes-network-policy-recipes)
- [Calico Network Policy](https://docs.tigera.io/calico/latest/network-policy/)
- [Cilium Network Policy](https://docs.cilium.io/en/stable/security/policy/)
- [Network Policies API Reference](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.30/#networkpolicy-v1-networking-k8s-io)

## Hands-On Practice

Practice exercises for Network Policy are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
