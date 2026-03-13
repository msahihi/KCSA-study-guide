# Attacker on the Network

## Overview

Kubernetes clusters rely on network communication between all components -- pods communicate with each other, kubelets talk to the API server, and applications reach external services. By default, this traffic is largely unencrypted and unauthenticated at the pod level. An attacker who gains a foothold on the cluster network can intercept traffic, spoof services, perform man-in-the-middle attacks, and exploit exposed APIs. The KCSA exam tests your knowledge of these network-based threats and the corresponding defenses: Network Policies, service mesh mTLS, and API endpoint hardening.

## Key Topics

### Network-Based Attacks in Kubernetes

Kubernetes uses a **flat network model** by default: every pod can reach every other pod across the cluster without NAT. While this simplifies networking, it creates a large attack surface.

```
+------------------------------------------------------------------+
|                    Cluster Flat Network                           |
|                                                                  |
|  +-------+    No AuthN/AuthZ    +-------+                        |
|  | Pod A | ===================> | Pod B |   Unencrypted by       |
|  +-------+    No Encryption     +-------+   default              |
|       |                              |                           |
|       |    +----------------+        |                           |
|       +--> | Any Pod Can    | <------+                           |
|            | Reach Any Pod  |                                    |
|            +----------------+                                    |
|                                                                  |
|  +--------+                    +---------+                       |
|  | kubelet|                    | API Svr |                       |
|  | :10250 |                    | :6443   |                       |
|  +--------+                    +---------+                       |
+------------------------------------------------------------------+
```

#### ARP Spoofing

In overlay networks that use ARP (e.g., bridge-based CNI plugins), an attacker pod can send falsified ARP responses to redirect traffic:

```bash
# Inside a compromised pod with NET_RAW capability
# Attacker tricks other pods into sending traffic through the attacker's pod
arpspoof -i eth0 -t <victim-pod-ip> <gateway-ip>
```

**Mitigation:**

- Drop the `NET_RAW` capability (included in Pod Security Standards Restricted profile)
- Use CNI plugins that do not rely on ARP (e.g., Calico in eBPF mode)

```yaml
# Drop NET_RAW to prevent ARP spoofing
securityContext:
  capabilities:
    drop:
    - ALL
    # NET_RAW is dropped -- no raw socket access
```

#### DNS Spoofing

Kubernetes uses CoreDNS for in-cluster service discovery. An attacker can poison DNS responses to redirect traffic to malicious endpoints:

```
Normal flow:
  Pod A -> CoreDNS -> "backend.default.svc" = 10.96.0.5

Spoofed flow:
  Pod A -> Attacker Pod (fake DNS) -> "backend.default.svc" = 10.244.1.99 (attacker)
```

**Mitigation:**

- Restrict access to CoreDNS with Network Policies
- Use DNSSEC where supported
- Monitor for unauthorized DNS servers running in the cluster

#### Man-in-the-Middle (MITM) Attacks

Without encryption, pod-to-pod traffic can be intercepted by an attacker positioned on the network path:

```bash
# Attacker captures traffic between pods using tcpdump
# (requires NET_RAW or CAP_NET_ADMIN capability)
tcpdump -i eth0 -w /tmp/capture.pcap host <target-pod-ip>

# Or uses mitmproxy to intercept and modify HTTP traffic
mitmproxy --mode transparent --listen-port 8080
```

**Impact:** Credentials, tokens, API keys, and application data transmitted in plaintext can be captured.

### Pod-to-Pod Traffic Interception

By default, pod-to-pod traffic is unencrypted. Any pod on the same node (or same network segment) can potentially observe traffic from other pods.

**Attack scenario:**

1. Attacker compromises a pod in the cluster
2. The pod has `NET_RAW` or `NET_ADMIN` capabilities
3. Attacker runs packet capture tools to intercept traffic from neighboring pods
4. Sensitive data (credentials, PII, API responses) is captured

```yaml
# Vulnerable: Pod with NET_RAW capability (default in many configurations)
apiVersion: v1
kind: Pod
metadata:
  name: vulnerable-pod
spec:
  containers:
  - name: app
    image: app:latest
    # No securityContext -- may inherit NET_RAW by default
```

### Service Mesh as Mitigation (mTLS)

A **service mesh** like Istio, Linkerd, or Cilium provides automatic mutual TLS (mTLS) between pods, encrypting all pod-to-pod traffic and providing identity-based authentication.

```
Without Service Mesh:
  Pod A ---[plaintext HTTP]---> Pod B

With Service Mesh (mTLS):
  Pod A -> [Sidecar Proxy] ---[mTLS encrypted]---> [Sidecar Proxy] -> Pod B
           (Envoy/Linkerd)                         (Envoy/Linkerd)
```

#### Istio mTLS Configuration

```yaml
# Istio PeerAuthentication: Require mTLS for all pods in namespace
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: strict-mtls
  namespace: production
spec:
  mtls:
    mode: STRICT  # All traffic must be mTLS encrypted
---
# Istio AuthorizationPolicy: Only allow specific services to communicate
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: frontend-to-backend-only
  namespace: production
spec:
  selector:
    matchLabels:
      app: backend
  action: ALLOW
  rules:
  - from:
    - source:
        principals: ["cluster.local/ns/production/sa/frontend-sa"]
    to:
    - operation:
        methods: ["GET", "POST"]
        paths: ["/api/*"]
```

**What mTLS provides:**

- **Encryption** -- Traffic between pods is encrypted (prevents interception)
- **Authentication** -- Each pod presents a certificate proving its identity (prevents spoofing)
- **Authorization** -- Policies can restrict which services communicate (replaces Network Policies at L7)

### Network Policies for Network Segmentation

**Network Policies** are the Kubernetes-native mechanism for controlling pod-to-pod communication:

```yaml
# Default deny all ingress and egress for the namespace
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
---
# Allow frontend to communicate with backend on port 8080 only
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-to-backend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - protocol: TCP
      port: 8080
---
# Allow backend to reach the database and nothing else
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-egress
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
  - Egress
  egress:
  # DNS resolution
  - to:
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
  # Database access
  - to:
    - podSelector:
        matchLabels:
          app: database
    ports:
    - protocol: TCP
      port: 5432
```

**Critical points about Network Policies:**

- **They require a CNI plugin that supports them** (Calico, Cilium, Weave Net) -- the default kubenet does not enforce Network Policies
- **Without any Network Policy, all traffic is allowed** -- the default is "allow all"
- **They are namespace-scoped** and selected by pod labels
- **They are additive** -- multiple policies on the same pod are unioned (there is no "deny" rule, only narrowing of allowed traffic)

### Metadata API Attacks

In cloud environments (AWS, GCP, Azure), the **instance metadata service** is accessible from pods and can expose sensitive information:

```bash
# Inside a pod on AWS -- accessing the instance metadata API
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/node-role

# Response contains temporary AWS credentials:
# {
#   "AccessKeyId": "ASIA...",
#   "SecretAccessKey": "...",
#   "Token": "...",
#   "Expiration": "..."
# }
```

**Impact:** An attacker in a pod can steal the node's cloud IAM credentials, potentially accessing cloud resources (S3 buckets, databases, other services).

**Mitigations:**

```yaml
# 1. Network Policy: Block access to metadata API
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: block-metadata-api
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  # Allow all egress EXCEPT the metadata API
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
        - 169.254.169.254/32
```

```bash
# 2. AWS: Use IMDSv2 (requires token-based access)
aws ec2 modify-instance-metadata-options \
  --instance-id i-1234567890abcdef0 \
  --http-tokens required \
  --http-put-response-hop-limit 1  # Prevents container access

# 3. Use pod-level IAM (AWS IRSA, GKE Workload Identity)
# instead of node-level IAM
```

### Protecting the Kubelet API

The **kubelet API** (default port 10250) provides access to exec into containers, view logs, and list pods on the node. If exposed without authentication, it is a critical attack vector:

```bash
# Unauthenticated kubelet API access (if misconfigured)
# List pods on the node
curl -sk https://<node-ip>:10250/pods

# Execute commands in a container
curl -sk https://<node-ip>:10250/run/<namespace>/<pod>/<container> \
  -d "cmd=cat /var/run/secrets/kubernetes.io/serviceaccount/token"

# Read-only port (even worse -- no auth at all)
curl http://<node-ip>:10255/pods
```

**Securing the kubelet:**

```yaml
# kubelet configuration for secure operation
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false          # Disable anonymous access
  webhook:
    enabled: true           # Use API server for authentication
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook             # Use API server for authorization
readOnlyPort: 0             # Disable the read-only port (10255)
```

### API Server Network Exposure

The **kube-apiserver** should have limited network exposure:

```
+------------------------------------------------------------------+
|  WRONG: API Server exposed to the internet                       |
|                                                                  |
|  Internet ---> :6443 (API Server)                                |
|                                                                  |
+------------------------------------------------------------------+
|  RIGHT: API Server behind firewall with restricted access        |
|                                                                  |
|  Internet --X--> Firewall ---> Bastion/VPN ---> :6443            |
|                                                                  |
|  Node Network ---> :6443 (for kubelet communication)             |
|  Pod Network  ---> :6443 (restricted by Network Policy)          |
+------------------------------------------------------------------+
```

**Best practices for API server network security:**

- Restrict API server access to known IP ranges using firewall rules or `--authorized-networks` (managed Kubernetes)
- Use a private API endpoint (no public IP) where possible
- Require VPN or bastion host for administrator access
- Use Network Policies to restrict which pods can reach the API server
- Enable audit logging for all API server access

## Practice Example

**Scenario:** An attacker compromises a pod in the `default` namespace. The cluster has no Network Policies. The attacker scans the network, discovers the kubelet API on each node, and begins executing commands in other pods.

**Mitigation: Layer network defenses.**

```yaml
# 1. Default deny all traffic in every namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
---
# 2. Block pod access to node network (kubelet, metadata API)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-node-and-metadata-access
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  # Allow DNS
  - to:
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
  # Allow only pod-network CIDR, not node network
  - to:
    - ipBlock:
        cidr: 10.244.0.0/16    # Pod CIDR only
    - ipBlock:
        cidr: 10.96.0.0/12     # Service CIDR only
  # Block node CIDR (10.0.0.0/24) and metadata API (169.254.169.254)
  # implicitly by not including them
---
# 3. Istio mTLS: Encrypt and authenticate all pod-to-pod traffic
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default-strict
  namespace: default
spec:
  mtls:
    mode: STRICT
```

```yaml
# 4. Secure kubelet configuration on all nodes
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
authorization:
  mode: Webhook
readOnlyPort: 0
```

## Key Points to Remember

- **Kubernetes uses a flat network by default** -- all pods can communicate with all other pods without authentication or encryption, making network segmentation critical.
- **Network Policies are the Kubernetes-native mechanism** for network segmentation, but they require a compatible CNI plugin (Calico, Cilium) and are not enforced without one.
- **Service mesh mTLS** (Istio, Linkerd, Cilium) encrypts and authenticates pod-to-pod traffic, preventing interception and spoofing attacks.
- **The cloud instance metadata API** (169.254.169.254) is accessible from pods by default and can expose node IAM credentials -- block it with Network Policies or use pod-level IAM (IRSA, Workload Identity).
- **The kubelet API (port 10250)** must have anonymous access disabled and webhook authentication/authorization enabled; the read-only port (10255) should be completely disabled.
- **ARP spoofing and packet capture** require the `NET_RAW` capability -- drop all capabilities by default to prevent these attacks.
- **The API server** should not be exposed to the internet; use private endpoints, VPN access, and IP allowlisting to restrict access.

## Study Resources

- [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Cluster Networking](https://kubernetes.io/docs/concepts/cluster-administration/networking/)
- [Securing a Cluster](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/)
- [Kubelet Authentication/Authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/)
- [Istio Security](https://istio.io/latest/docs/concepts/security/)
- [CNCF Cloud Native Security Whitepaper -- Network Security](https://github.com/cncf/tag-security/blob/main/community/resources/security-whitepaper/v2/cloud-native-security-whitepaper.md)

## Hands-On Practice

Labs for this topic: [../../labs/04-kubernetes-threat-model/](../../labs/04-kubernetes-threat-model/)
