# Domain 5: Platform Security (16%)

## Overview

Platform Security is the fifth domain of the KCSA exam, accounting for **16%** of the total exam weight. This domain focuses on the broader platform-level security mechanisms that protect Kubernetes environments beyond core cluster components. It covers supply chain integrity, image management, runtime observability, service mesh architectures, PKI infrastructure, network connectivity, and admission control policies.

Mastering this domain requires understanding how security is enforced across the entire software delivery lifecycle -- from building and signing container images, through deploying them with admission control gates, to monitoring their runtime behavior with observability tools.

## Topics Covered

| Topic | Description | Study File |
|-------|-------------|------------|
| **Supply Chain Security** | SLSA framework, provenance, attestation, SBOM, artifact signing | [supply-chain-security.md](supply-chain-security.md) |
| **Image Repository** | Registry security, image scanning, vulnerability management, content trust | [image-repository.md](image-repository.md) |
| **Observability** | Security logging, monitoring, Falco, audit logs, eBPF-based tools | [observability.md](observability.md) |
| **Service Mesh** | mTLS, service-to-service auth, Istio/Linkerd, zero-trust networking | [service-mesh.md](service-mesh.md) |
| **PKI** | Certificate authorities, CSRs, TLS for components, cert-manager, rotation | [pki.md](pki.md) |
| **Connectivity** | Ingress/egress security, TLS termination, API gateways, DNS security | [connectivity.md](connectivity.md) |
| **Admission Control** | Admission controllers, webhooks, OPA Gatekeeper, Kyverno, policy enforcement | [admission-control.md](admission-control.md) |

## How This Domain Fits Into the Exam

Platform Security bridges the gap between Kubernetes cluster internals (Domain 2) and organizational compliance (Domain 6). While Domain 2 focuses on securing the control plane and worker nodes themselves, Domain 5 addresses the ecosystem of tools, policies, and practices that secure the platform as a whole:

- **Supply chain** and **image repository** security ensure that only trusted, verified software enters the cluster.
- **Admission control** enforces organizational policies at deploy time, acting as a gatekeeper for workloads.
- **Service mesh** and **PKI** provide encrypted, authenticated communication between services.
- **Connectivity** addresses how workloads are safely exposed and how network traffic is protected.
- **Observability** provides the visibility needed to detect, investigate, and respond to security incidents.

## Study Approach

1. **Understand the tools**: Know what Trivy, Falco, OPA Gatekeeper, Kyverno, cert-manager, Istio, and cosign do and when to use each.
2. **Know the built-in controllers**: Be familiar with Kubernetes native admission controllers like `PodSecurity`, `NodeRestriction`, `AlwaysPullImages`, and `ResourceQuota`.
3. **Practice YAML configurations**: Many exam questions test your ability to read and understand configuration snippets for admission webhooks, network policies, service mesh configs, and certificate resources.
4. **Think in layers**: Platform security is about defense in depth -- supply chain integrity, admission gates, runtime monitoring, and encrypted communications all work together.
5. **Focus on Kubernetes v1.30.x**: Be aware of features that have reached GA (General Availability) status, especially Pod Security Admission which replaced PodSecurityPolicy.

## Hands-On Labs

Practice exercises for this domain are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.

## Key Official Documentation

- [Kubernetes Admission Controllers](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/)
- [Certificate Signing Requests](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/)
- [Managing TLS in a Cluster](https://kubernetes.io/docs/tasks/tls/managing-tls-in-a-cluster/)
- [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
