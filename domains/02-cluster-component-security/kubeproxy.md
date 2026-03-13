# KubeProxy Security

## Overview

**kube-proxy** is a network component that runs on every node in the cluster. It maintains network rules that allow communication to pods via Kubernetes **Services**. When a client connects to a Service's ClusterIP or NodePort, kube-proxy is responsible for routing that traffic to the correct backend pod. While kube-proxy itself does not directly handle authentication or authorization, its configuration has important security implications because it controls network-level traffic flow, and misconfigurations can expose services unintentionally or enable network-based attacks.

Understanding kube-proxy's proxy modes, their security trade-offs, and modern alternatives like eBPF-based networking (Cilium) is relevant for the KCSA exam.

## Key Topics

### Role of kube-proxy

```
Client (inside or outside cluster)
     |
     v
+-----------+
|  Service  |  (ClusterIP, NodePort, LoadBalancer)
| (virtual) |
+-----------+
     |
     v (kube-proxy translates Service IP -> Pod IP)
+-----------+
| kube-proxy|  Maintains network rules on each node
+-----------+
     |
     v
+-----------+
|   Pod(s)  |  (actual backend endpoints)
+-----------+
```

kube-proxy:

- **Watches** the API server for Service and EndpointSlice objects.
- **Programs** network rules (iptables, IPVS, or nftables) to route traffic from Service IPs to pod IPs.
- Runs as a **DaemonSet** on every node (in kubeadm clusters).
- Does **not** proxy traffic itself in modern modes -- it configures kernel-level packet forwarding.

### Proxy Modes

kube-proxy supports multiple modes for implementing Service routing. Each mode has different security and performance characteristics.

#### iptables Mode (Default)

```bash
# kube-proxy configured in iptables mode
kube-proxy --proxy-mode=iptables
```

```
Packet arrives at Service ClusterIP
     |
     v
+------------------+
| iptables rules   |  (DNAT: rewrite destination IP from Service IP to Pod IP)
| (kernel-space)   |
+------------------+
     |
     v
Packet routed to backend Pod
```

**How it works:**

- kube-proxy creates **iptables rules** for each Service.
- Rules use **DNAT** (Destination NAT) to rewrite the packet's destination from the Service IP to a randomly selected pod IP.
- All packet processing happens in **kernel space** -- kube-proxy does not touch actual traffic.

**Security characteristics of iptables mode:**

| Aspect | Detail |
|--------|--------|
| Visibility | Rules visible via `iptables -t nat -L` -- can be inspected |
| Manipulation risk | Attacker with root on node can modify iptables rules |
| Scale limitation | Performance degrades with >5,000 Services (linear rule scanning) |
| Connection tracking | Uses conntrack -- can be exhausted under load |
| Random selection | Uses random probability for backend selection (not round-robin) |

```bash
# Inspect iptables rules created by kube-proxy
iptables -t nat -L KUBE-SERVICES -n
iptables -t nat -L KUBE-SVC-<hash> -n
```

#### IPVS Mode

```bash
# kube-proxy configured in IPVS mode
kube-proxy --proxy-mode=ipvs
```

```
Packet arrives at Service ClusterIP
     |
     v
+------------------+
| IPVS rules       |  (Layer-4 load balancer in kernel)
| (kernel-space)   |
+------------------+
     |
     v
Packet routed to backend Pod (round-robin, least-conn, etc.)
```

**How it works:**

- Uses the **IPVS** (IP Virtual Server) kernel module, which is a purpose-built Layer 4 load balancer.
- Each Service becomes a virtual server with backend pods as real servers.
- Supports multiple scheduling algorithms: round-robin, least connections, source hashing.

**Security characteristics of IPVS mode:**

| Aspect | Detail |
|--------|--------|
| Performance | O(1) connection routing -- better at scale than iptables |
| Visibility | Rules visible via `ipvsadm -Ln` |
| Load balancing | Supports multiple algorithms (round-robin, least-conn, etc.) |
| Connection tracking | Still uses conntrack |
| Kernel module | Requires IPVS kernel modules (`ip_vs`, `ip_vs_rr`, etc.) |
| Fallback | Falls back to iptables if IPVS modules are not available |

```bash
# Inspect IPVS rules
ipvsadm -Ln

# Check if IPVS kernel modules are loaded
lsmod | grep ip_vs
```

#### nftables Mode (New in v1.29+)

```bash
# kube-proxy configured in nftables mode
kube-proxy --proxy-mode=nftables
```

- Uses **nftables**, the modern replacement for iptables in the Linux kernel.
- Better performance and cleaner rule management than iptables.
- Available as a newer option in Kubernetes v1.29+.

### Security Implications of Each Mode

| Security Concern | iptables | IPVS | nftables |
|-----------------|----------|------|----------|
| Rule tampering by root | Yes -- any root user can modify | Yes -- root can alter | Yes -- root can alter |
| Scalability DoS risk | High (linear scanning at scale) | Low (O(1) routing) | Low |
| Kernel module dependencies | Minimal | Requires ip_vs modules | Requires nftables support |
| Audit trail | iptables logs | ipvsadm output | nftables logs |
| Network policy interaction | Works with most CNIs | Some CNI compatibility issues | Newer, fewer integrations |

**Key security concern for all modes:** kube-proxy rules run with **kernel-level privileges**. Any process with root access on a node can modify these rules to redirect traffic, intercept connections, or bypass network policies.

### Securing kube-proxy Configuration

```yaml
# kube-proxy ConfigMap (in kube-system namespace)
apiVersion: v1
kind: ConfigMap
metadata:
  name: kube-proxy
  namespace: kube-system
data:
  config.conf: |
    apiVersion: kubeproxy.config.k8s.io/v1alpha1
    kind: KubeProxyConfiguration
    mode: "iptables"
    metricsBindAddress: "127.0.0.1:10249"   # Bind metrics to localhost only
    conntrack:
      maxPerCore: 32768
      min: 131072
      tcpCloseWaitTimeout: 1h0m0s
      tcpEstablishedTimeout: 24h0m0s
```

```bash
# Security flags for kube-proxy
kube-proxy \
  --metrics-bind-address=127.0.0.1:10249 \  # Restrict metrics endpoint
  --profiling=false                            # Disable profiling
```

**Hardening kube-proxy:**

- **Bind metrics to localhost** -- prevent external access to metrics endpoint.
- **Disable profiling** -- prevent information disclosure via profiling data.
- kube-proxy runs as a **DaemonSet** with elevated privileges (it needs to modify kernel network rules).
- Restrict RBAC access to the kube-proxy **ConfigMap** and **ServiceAccount**.

### Replacing kube-proxy with eBPF (Cilium)

Modern Kubernetes deployments increasingly use **eBPF-based** networking, which can replace kube-proxy entirely.

```
Traditional (kube-proxy):          eBPF (Cilium, no kube-proxy):

Client -> iptables/IPVS -> Pod     Client -> eBPF program -> Pod
  (kernel tables modified by       (eBPF programs attached directly
   kube-proxy daemon)               to network interfaces)
```

#### Cilium as a kube-proxy Replacement

```bash
# Install Cilium with kube-proxy replacement
cilium install --set kubeProxyReplacement=true
```

```yaml
# Cilium Helm values for kube-proxy replacement
kubeProxyReplacement: true
k8sServiceHost: <api-server-ip>
k8sServicePort: 6443
bpf:
  masquerade: true
```

**Security advantages of eBPF-based networking:**

| Feature | kube-proxy | eBPF (Cilium) |
|---------|-----------|---------------|
| Network policy enforcement | Separate CNI required | Built-in, identity-based |
| L7 visibility | None | HTTP, gRPC, Kafka aware |
| Encryption | Not provided | WireGuard/IPsec built-in |
| Performance | Good (iptables/IPVS) | Better (direct eBPF in kernel) |
| Observability | Limited | Deep visibility via Hubble |
| Rule tampering | iptables rules editable | eBPF programs harder to tamper |

#### Security Benefits of eBPF

- **Identity-based policies**: Cilium uses cryptographic pod identities rather than IP addresses for network policies.
- **L7 awareness**: Can enforce policies at the application layer (e.g., allow only GET requests to `/api/v1/pods`).
- **Transparent encryption**: Built-in WireGuard or IPsec encryption for pod-to-pod traffic.
- **Reduced attack surface**: No need for kube-proxy DaemonSet with elevated privileges.

### Service Security

kube-proxy is responsible for implementing Service types, each with different security implications:

| Service Type | Exposure | Security Consideration |
|-------------|----------|----------------------|
| **ClusterIP** | Internal only | Default, most restrictive; not accessible from outside |
| **NodePort** | External via node IP | Opens a port on every node (30000-32767); use with caution |
| **LoadBalancer** | External via cloud LB | Cloud-managed; ensure LB has security groups/firewall |
| **ExternalName** | DNS alias | Can be abused for DNS-based attacks; no proxying involved |

```yaml
# Restrict external access to a NodePort service
# Use network policies and firewall rules to limit access
apiVersion: v1
kind: Service
metadata:
  name: my-service
spec:
  type: NodePort
  selector:
    app: my-app
  ports:
  - port: 80
    targetPort: 8080
    nodePort: 30080     # This port is open on EVERY node
  # Use externalTrafficPolicy to control routing
  externalTrafficPolicy: Local   # Only route to pods on the receiving node
```

- **`externalTrafficPolicy: Local`** preserves client source IP but may cause uneven load distribution.
- **`externalTrafficPolicy: Cluster`** (default) distributes traffic evenly but **masks the client source IP** through SNAT.
- Source IP preservation is important for **audit logging** and **IP-based access control**.

## Practice Example

**Scenario:** Audit the kube-proxy configuration and identify security concerns.

```bash
# Step 1: Check the kube-proxy mode and configuration
kubectl get configmap kube-proxy -n kube-system -o yaml

# Step 2: Check if kube-proxy is running as a DaemonSet
kubectl get daemonset kube-proxy -n kube-system

# Step 3: Verify metrics are not externally accessible
# From outside the node:
curl http://<node-ip>:10249/metrics
# Should be unreachable if bound to 127.0.0.1

# Step 4: Check for NodePort services that might be unnecessarily exposed
kubectl get services -A --field-selector spec.type=NodePort

# Step 5: Inspect iptables rules on a node
iptables -t nat -L KUBE-SERVICES -n | head -20
```

```bash
# Step 6: If using Cilium, verify kube-proxy replacement
cilium status
# Look for "KubeProxyReplacement: True"
```

## Key Points to Remember

- kube-proxy maintains **network rules** (iptables, IPVS, or nftables) on every node to route Service traffic to pods.
- **iptables mode** is the default; it uses DNAT rules but scales poorly beyond thousands of Services.
- **IPVS mode** provides better performance at scale with O(1) routing and multiple load-balancing algorithms.
- kube-proxy rules run at **kernel level** -- root access on a node means ability to tamper with traffic routing.
- **eBPF-based solutions** (Cilium) can replace kube-proxy with better security features: identity-based policies, L7 awareness, and built-in encryption.
- **NodePort** services expose ports on every node -- use firewall rules and network policies to restrict access.
- **`externalTrafficPolicy: Local`** preserves source IPs, which is important for auditing and IP-based access control.

## Study Resources

- [Service](https://kubernetes.io/docs/concepts/services-networking/service/)
- [Virtual IPs and Service Proxies](https://kubernetes.io/docs/reference/networking/virtual-ips/)
- [kube-proxy Reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-proxy/)
- [Cilium kube-proxy Replacement](https://docs.cilium.io/en/stable/network/kubernetes/kubeproxy-free/)

## Hands-On Practice

- [Lab: Network Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
