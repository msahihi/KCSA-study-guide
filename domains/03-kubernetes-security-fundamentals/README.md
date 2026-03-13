# Domain 3: Kubernetes Security Fundamentals (22%)

## Overview

This domain carries the **highest weight (22%)** on the KCSA exam and covers the core security mechanisms built into Kubernetes itself. You must understand how Kubernetes enforces pod-level security constraints, authenticates and authorizes users and workloads, manages secrets, isolates tenants, records audit trails, and controls network traffic between pods. Mastery of this domain is essential for passing the exam.

## Topics Covered

| Topic | Description | File |
|-------|-------------|------|
| **Pod Security Standards** | Three-tier pod security model (Privileged, Baseline, Restricted) and the fields each level controls | [pod-security-standards.md](pod-security-standards.md) |
| **Pod Security Admissions** | Built-in admission controller that enforces Pod Security Standards via namespace labels | [pod-security-admissions.md](pod-security-admissions.md) |
| **Authentication** | How users and service accounts prove their identity to the API server | [authentication.md](authentication.md) |
| **Authorization** | RBAC, ABAC, Node, and Webhook authorization modes that control what authenticated principals can do | [authorization.md](authorization.md) |
| **Secrets** | Storing, distributing, and protecting sensitive data within a cluster | [secrets.md](secrets.md) |
| **Isolation and Segmentation** | Namespace-based isolation, resource quotas, node isolation, and multi-tenancy patterns | [isolation-and-segmentation.md](isolation-and-segmentation.md) |
| **Audit Logging** | Recording and analyzing API server activity for security monitoring and compliance | [audit-logging.md](audit-logging.md) |
| **Network Policy** | Controlling pod-to-pod and pod-to-external network traffic using NetworkPolicy resources | [network-policy.md](network-policy.md) |

## Exam Weight Breakdown

This domain is 22% of the KCSA exam, which typically translates to approximately **15-17 questions** out of the total. The topics are heavily interrelated:

- **Pod Security Standards + Pod Security Admissions** work together to enforce workload security constraints
- **Authentication + Authorization** form the identity and access control pipeline
- **Secrets** management intersects with RBAC (who can read secrets) and encryption at rest
- **Isolation and Segmentation** relies on namespaces, RBAC, Network Policies, and resource quotas
- **Audit Logging** monitors and records all of the above activities
- **Network Policy** provides the network-layer enforcement for segmentation

## Key Kubernetes Security Architecture

```
                         ┌─────────────────────────────┐
                         │        API Request           │
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │      Authentication          │
                         │  (X.509, OIDC, Tokens, etc.) │
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │       Authorization          │
                         │   (RBAC, ABAC, Node, Webhook)│
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │    Admission Controllers     │
                         │  (Pod Security Admission,    │
                         │   Validating/Mutating)       │
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │         etcd Storage         │
                         │  (Secrets encryption at rest)│
                         └──────────────┬──────────────┘
                                        │
                                        ▼
                         ┌─────────────────────────────┐
                         │     Runtime Enforcement      │
                         │  (Network Policies, PSS,     │
                         │   Resource Quotas, Isolation) │
                         └─────────────────────────────┘
```

## Study Strategy

1. **Start with Authentication and Authorization** -- understand how identity and access control work before moving to other topics
2. **Master Pod Security Standards and PSA** -- know the three levels cold and which fields each level restricts
3. **Practice writing RBAC manifests** -- Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings
4. **Understand Secrets management end-to-end** -- creation, storage, access patterns, encryption at rest
5. **Build NetworkPolicy resources from scratch** -- default deny, allow specific traffic, ingress/egress rules
6. **Configure audit policies** -- know the four audit levels and when to use each
7. **Connect the dots** -- understand how all these mechanisms work together in a defense-in-depth model

## Prerequisites

- Basic understanding of Kubernetes objects (Pods, Namespaces, Deployments)
- Familiarity with YAML syntax
- Understanding of TLS and X.509 certificates (covered in Domain 2)

## Hands-On Labs

Practice exercises for this domain are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).

## Study Resources

- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/)
- [RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [Managing Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
