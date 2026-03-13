# Domain 2: Kubernetes Cluster Component Security (22%)

## Domain Overview

Kubernetes Cluster Component Security is the **second-highest weighted domain** on the KCSA exam at **22%**. This domain tests your understanding of the security posture of every core Kubernetes component -- from the API server and etcd to the kubelet, container runtime, and networking layer. You must know how each component can be hardened, what attack surfaces they expose, and how they communicate securely with one another.

A production-grade Kubernetes cluster is only as secure as its weakest component. This domain requires you to understand the security configuration of control plane components (API server, controller manager, scheduler, etcd), node-level components (kubelet, container runtime, kube-proxy), and cross-cutting concerns (networking, storage, client access).

---

## Topics Covered

| # | Topic | Description |
|---|-------|-------------|
| 1 | [API Server](api-server.md) | Authentication, authorization, admission control, audit logging, TLS, and security flags |
| 2 | [Controller Manager](controller-manager.md) | Security-relevant controllers, service account credentials, TLS, least privilege |
| 3 | [Scheduler](scheduler.md) | Scheduler security considerations, authentication, authorization, custom schedulers |
| 4 | [Kubelet](kubelet.md) | Kubelet authentication/authorization, TLS bootstrapping, read-only port, CIS benchmarks |
| 5 | [Container Runtime](container-runtime.md) | CRI, containerd, runtime classes, sandboxed runtimes, seccomp, AppArmor |
| 6 | [KubeProxy](kubeproxy.md) | Proxy modes, iptables vs IPVS, eBPF alternatives, service security |
| 7 | [Pod](pod.md) | Security contexts, Pod Security Standards, privilege escalation prevention |
| 8 | [Etcd](etcd.md) | Encryption at rest, TLS for peer/client communication, backup security, access control |
| 9 | [Container Networking](container-networking.md) | CNI plugin security, pod-to-pod encryption, DNS security, ingress security |
| 10 | [Client Security](client-security.md) | kubectl security, kubeconfig protection, authentication methods, context management |
| 11 | [Storage](storage.md) | PersistentVolume security, volume encryption, secrets in volumes, CSI driver security |

---

## Kubernetes Cluster Architecture (Security View)

```
                         +---------------------+
                         |   External Clients   |
                         | (kubectl, CI/CD, UI) |
                         +----------+----------+
                                    |
                              TLS / AuthN / AuthZ
                                    |
                         +----------v----------+
                         |    kube-apiserver    |  <-- Central gateway; all requests pass here
                         |  (AuthN -> AuthZ ->  |
                         |   Admission Control) |
                         +--+-----+--------+---+
                            |     |        |
               +------------+     |        +-------------+
               |                  |                      |
    +----------v---+    +---------v--------+    +--------v--------+
    |     etcd     |    | controller-mgr   |    |   kube-scheduler |
    | (encrypted   |    | (service account |    | (pod placement   |
    |  at rest)    |    |  credentials)    |    |  decisions)      |
    +--------------+    +------------------+    +-----------------+
                                    |
               +--------------------+--------------------+
               |                    |                    |
    +----------v---+     +----------v---+     +----------v---+
    |   kubelet    |     |   kubelet    |     |   kubelet    |
    | (TLS, authz) |     | (TLS, authz) |     | (TLS, authz) |
    +------+-------+     +------+-------+     +------+-------+
           |                    |                    |
    +------v-------+     +------v-------+     +------v-------+
    |  Container   |     |  Container   |     |  Container   |
    |  Runtime     |     |  Runtime     |     |  Runtime     |
    | (sandboxing) |     | (sandboxing) |     | (sandboxing) |
    +--------------+     +--------------+     +--------------+
           |                    |                    |
    +------v--------------------v--------------------v-------+
    |              Container Networking (CNI)                 |
    |         (Network Policies, Pod-to-Pod Encryption)       |
    +--------------------------------------------------------+
```

---

## Key Security Principles for This Domain

1. **Defense in Depth** -- Secure every component independently; do not rely on a single layer.
2. **Least Privilege** -- Each component should have only the permissions it needs.
3. **Mutual TLS** -- All component-to-component communication should be encrypted and authenticated.
4. **Encryption at Rest** -- Sensitive data in etcd must be encrypted.
5. **Audit Everything** -- Enable API audit logging to track who did what and when.
6. **Minimize Attack Surface** -- Disable anonymous access, read-only ports, and unnecessary features.

---

## Related Labs

| Lab | Description |
|-----|-------------|
| [Lab: API Server Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md) | Harden API server configuration and test authentication |
| [Lab: Kubelet Security](../../labs/02-cluster-component-security/lab-03-kubelet-security.md) | Disable anonymous kubelet access and configure TLS |
| [Lab: Etcd Encryption](../../labs/02-cluster-component-security/lab-02-etcd-security.md) | Configure encryption at rest for etcd secrets |
| [Lab: Pod Security Standards](../../labs/02-cluster-component-security/lab-01-api-server-security.md) | Enforce Pod Security Standards at namespace level |
| [Lab: Container Runtime Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md) | Configure RuntimeClasses and seccomp profiles |
| [Lab: Network Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md) | Implement network policies and test pod isolation |

---

## Study Resources

- [Kubernetes Components Overview](https://kubernetes.io/docs/concepts/overview/components/)
- [Securing a Cluster](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/)
- [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/)
- [Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [PKI Certificates and Requirements](https://kubernetes.io/docs/setup/best-practices/certificates/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [Kubernetes Security Checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)

---

## Exam Tips

- This domain is heavily focused on **control plane hardening** -- know the security flags for every component.
- Understand the **API request flow**: Authentication -> Authorization -> Admission Control.
- Know the difference between **encryption in transit** (TLS) and **encryption at rest** (EncryptionConfiguration).
- Be familiar with **Pod Security Standards** (Privileged, Baseline, Restricted) as the replacement for PodSecurityPolicy.
- Understand why **etcd** is the most critical component to protect -- it contains all cluster state and secrets.
- Know how **kubelet** can be exploited if misconfigured (anonymous access, read-only port).
