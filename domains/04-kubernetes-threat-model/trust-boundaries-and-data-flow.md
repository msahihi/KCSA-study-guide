# Trust Boundaries and Data Flow

## Overview

Trust boundaries in Kubernetes define the points where data or execution passes between components with different levels of trust. Understanding these boundaries and how data flows through a cluster is foundational to threat modeling. The KCSA exam expects you to identify where trust transitions occur, what the STRIDE threat model reveals about each boundary, and why the API server serves as the central trust broker in every Kubernetes cluster.

## Key Topics

### Trust Zones in Kubernetes

Kubernetes clusters operate across multiple **trust zones**, each with distinct security characteristics. Traffic crossing from one zone to another must be authenticated, authorized, and often encrypted.

```
+-------------------------------------------------------------------+
|                         INTERNET (Untrusted)                      |
+----------------------------+--------------------------------------+
                             |
+----------------------------v--------------------------------------+
|                      DMZ / EDGE ZONE                              |
|        (Ingress Controllers, Load Balancers, WAF)                 |
+----------------------------+--------------------------------------+
                             |
+----------------------------v--------------------------------------+
|                     CLUSTER NETWORK ZONE                          |
|  +---------------------+  +--------------------+                  |
|  |   CONTROL PLANE     |  |   WORKER NODES     |                 |
|  |   ZONE              |  |   ZONE             |                 |
|  |                     |  |                    |                  |
|  | +-------+ +------+  |  | +------+ +------+ |                  |
|  | |API Srv| | etcd |  |  | |kubelT| |kube- | |                  |
|  | +-------+ +------+  |  | |      | |proxy | |                  |
|  | |Sched  | |CCM   |  |  | +------+ +------+ |                  |
|  | +-------+ +------+  |  |   +----+ +----+   |                  |
|  +---------------------+  |   |Pod | |Pod |   |                  |
|                            |   +----+ +----+   |                  |
|                            +--------------------+                  |
+-------------------------------------------------------------------+
```

**Key trust zones:**

- **Internet** -- Fully untrusted. All external users, attackers, and external services reside here.
- **DMZ / Edge** -- Semi-trusted. Ingress controllers and load balancers accept external traffic and route it inward.
- **Cluster Network** -- Internal cluster communication. Pods, services, and nodes communicate over a flat network by default.
- **Control Plane** -- Highly trusted. The API server, etcd, scheduler, and controller manager operate here.
- **Node** -- Each worker node is a trust boundary. Compromise of one node should not automatically compromise others.
- **Pod** -- The smallest deployable unit. Each pod has its own network namespace and can contain multiple containers sharing that namespace.

### Data Flow Diagrams

Understanding how data flows through Kubernetes is critical for identifying where interception, tampering, or unauthorized access could occur.

#### kubectl to API Server to etcd

```
+--------+       HTTPS/TLS        +------------+       mTLS        +------+
| kubectl| --------------------->  | API Server | ----------------> | etcd |
| (User) |   Bearer Token /       |            |   Client Cert     |      |
+--------+   Client Cert          +------+-----+                   +------+
                                         |
                                         | AuthN -> AuthZ -> Admission
                                         |
                                  +------v-----+
                                  | Stored     |
                                  | Object     |
                                  +------------+
```

- **kubectl** authenticates to the API server via bearer tokens, client certificates, or OIDC tokens
- The **API server** performs authentication, authorization (RBAC), and admission control before processing the request
- **etcd** stores the resulting object; communication between API server and etcd uses mutual TLS (mTLS)

#### Kubelet to Container Runtime

```
+------------+        gRPC/CRI         +-------------------+
|  kubelet   | ----------------------> | Container Runtime |
| (on node)  |                         | (containerd/CRI-O)|
+-----+------+                         +---------+---------+
      |                                          |
      | Watches API Server                       | Manages
      | for Pod specs                            | Containers
      |                                          |
+-----v------+                         +---------v---------+
| API Server |                         |    Containers     |
+------------+                         +-------------------+
```

- The **kubelet** watches the API server for pod assignments and instructs the container runtime via the **Container Runtime Interface (CRI)**
- The container runtime (containerd, CRI-O) pulls images, creates containers, and manages their lifecycle
- The kubelet also exposes its own API (port 10250) that can be a target if not properly secured

#### Pod-to-Pod Communication

```
+-------+                              +-------+
| Pod A | ------ Cluster Network -----> | Pod B |
+-------+    (flat, unencrypted by     +-------+
              default -- no AuthN/AuthZ)
```

- By default, all pods can communicate with all other pods across the cluster network
- No authentication or authorization is enforced at the network level without **Network Policies** or a **service mesh**

### STRIDE Threat Model Applied to Kubernetes

The **STRIDE** model is a structured approach to identifying threats. Each letter represents a threat category:

| STRIDE Category | Kubernetes Example | Trust Boundary Affected |
|---|---|---|
| **S**poofing | Forging service account tokens, impersonating users | API Server authentication |
| **T**ampering | Modifying pod specs in transit, altering etcd data | API Server <-> etcd, Admission Control |
| **R**epudiation | Lack of audit logs for API actions | API Server audit logging |
| **I**nformation Disclosure | Reading Secrets from etcd, sniffing pod traffic | etcd encryption, network encryption |
| **D**enial of Service | Resource exhaustion, API server flooding | Resource quotas, rate limiting |
| **E**levation of Privilege | Container breakout, RBAC misconfiguration | Pod Security, RBAC |

### API Server as the Central Trust Broker

The **kube-apiserver** is the single point through which all cluster operations must pass. It serves as the central trust broker by enforcing:

1. **Authentication (AuthN)** -- Verifying the identity of the requester (certificates, tokens, OIDC)
2. **Authorization (AuthZ)** -- Checking if the authenticated identity is allowed to perform the action (RBAC, ABAC, Webhook)
3. **Admission Control** -- Validating and mutating requests before they are persisted (ValidatingWebhookConfiguration, MutatingWebhookConfiguration, Pod Security Admission)

```yaml
# Example: API server configuration with multiple auth mechanisms
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    # Authentication
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    - --oidc-issuer-url=https://accounts.example.com
    - --oidc-client-id=kubernetes
    # Authorization
    - --authorization-mode=Node,RBAC
    # Admission Control
    - --enable-admission-plugins=NodeRestriction,PodSecurity
    # Audit Logging
    - --audit-log-path=/var/log/kubernetes/audit.log
    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml
    # etcd mTLS
    - --etcd-cafile=/etc/kubernetes/pki/etcd/ca.crt
    - --etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt
    - --etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key
```

### What Crosses Trust Boundaries

Every time data or a request crosses a trust boundary, it must be subject to security controls. Key boundary crossings in Kubernetes include:

| Crossing | From | To | Security Controls |
|---|---|---|---|
| User request | Internet | API Server | TLS, AuthN, AuthZ, Admission |
| Pod scheduling | API Server | kubelet | Node authorization, TLS |
| Image pull | Container Runtime | Registry | Image verification, pull secrets |
| Pod communication | Pod | Pod | Network Policies, mTLS (mesh) |
| Secret access | Pod | API Server | RBAC, projected volumes |
| etcd read/write | API Server | etcd | mTLS, encryption at rest |
| Kubelet API | External/Pod | kubelet | Authentication, authorization |
| Metadata API | Pod | Cloud Provider | Network restrictions, IAM |

### Identifying Trust Boundary Violations

Common scenarios where trust boundaries are improperly enforced:

- **Anonymous authentication enabled** on the API server (`--anonymous-auth=true` with permissive RBAC)
- **Kubelet read-only port** exposed (`--read-only-port=10255`) allowing unauthenticated access
- **etcd accessible** from outside the control plane without mTLS
- **No Network Policies** allowing any pod to reach any other pod or the API server
- **Service account tokens auto-mounted** in pods that do not need API access

## Practice Example

**Scenario:** You discover that pods in a multi-tenant cluster can communicate freely with the API server and with each other, including across namespace boundaries. An attacker who compromises one pod could pivot to other tenants.

**Mitigation: Enforce trust boundaries with Network Policies and disable unnecessary API access.**

```yaml
# Network Policy: Deny all ingress and egress by default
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
---
# Network Policy: Allow only required egress to DNS and specific services
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-and-app
  namespace: tenant-a
spec:
  podSelector:
    matchLabels:
      app: frontend
  policyTypes:
  - Egress
  egress:
  # Allow DNS resolution
  - to:
    - namespaceSelector: {}
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
  # Allow communication to backend in same namespace only
  - to:
    - podSelector:
        matchLabels:
          app: backend
    ports:
    - protocol: TCP
      port: 8080
---
# ServiceAccount with automountServiceAccountToken disabled
apiVersion: v1
kind: ServiceAccount
metadata:
  name: frontend-sa
  namespace: tenant-a
automountServiceAccountToken: false
---
# Pod that does not mount a service account token
apiVersion: v1
kind: Pod
metadata:
  name: frontend
  namespace: tenant-a
  labels:
    app: frontend
spec:
  serviceAccountName: frontend-sa
  containers:
  - name: app
    image: registry.example.com/frontend:v1.2.0
```

## Key Points to Remember

- **The API server is the central trust broker** -- all cluster operations pass through it, and it enforces AuthN, AuthZ, and Admission Control at every request.
- **Kubernetes has a flat network by default** -- without Network Policies, all pods can communicate with all other pods, violating the principle of least privilege.
- **STRIDE provides a structured framework** for identifying threats at each trust boundary (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege).
- **Trust zones include** Internet, DMZ/Edge, Cluster Network, Control Plane, Node, and Pod -- each transition between zones should have explicit security controls.
- **etcd is the most sensitive component** -- it stores all cluster state including Secrets, and must be protected with mTLS and encryption at rest.
- **Service account tokens cross trust boundaries** -- auto-mounted tokens give pods API access that may not be needed; disable auto-mounting when possible.
- **Kubelet API (port 10250)** is a trust boundary that must be authenticated and authorized; the read-only port (10255) should be disabled.

## Study Resources

- [Kubernetes Security Concepts](https://kubernetes.io/docs/concepts/security/)
- [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/)
- [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes SIG-Security Threat Model](https://github.com/kubernetes/sig-security/blob/main/sig-security-docs/papers/kubernetes-threat-model/kubernetes-threat-model.md)
- [STRIDE Threat Model (Microsoft)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [CNCF Cloud Native Security Whitepaper](https://github.com/cncf/tag-security/blob/main/community/resources/security-whitepaper/v2/cloud-native-security-whitepaper.md)

## Hands-On Practice

Labs for this topic: [../../labs/04-kubernetes-threat-model/](../../labs/04-kubernetes-threat-model/)
