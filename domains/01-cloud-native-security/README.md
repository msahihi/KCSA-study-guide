# Domain 1: Overview of Cloud Native Security (14%)

## Domain Overview

Cloud Native Security is a foundational domain in the KCSA exam, accounting for **14% of the total score**. This domain tests your understanding of how security is applied across the entire cloud native stack -- from infrastructure and cloud providers through clusters, containers, and application code. You must understand the layered security model (the 4Cs), how isolation techniques protect workloads, how artifacts and images are secured, and the frameworks and controls that govern cloud native environments.

The core principle of this domain is **defense in depth**: no single layer of security is sufficient. Each layer of the cloud native stack must implement its own security controls, and those controls must work together to provide comprehensive protection.

---

## Topics

| # | Topic | Description |
|---|-------|-------------|
| 1 | [The 4Cs of Cloud Native Security](the-4cs-of-cloud-native-security.md) | The layered security model: Cloud, Cluster, Container, Code |
| 2 | [Cloud Provider and Infrastructure Security](cloud-provider-and-infrastructure-security.md) | Shared responsibility, IAM, VPC, node hardening, CIS benchmarks |
| 3 | [Controls and Frameworks](controls-and-frameworks.md) | Security controls (preventive, detective, corrective), NIST, CIS, compliance |
| 4 | [Isolation Techniques](isolation-techniques.md) | Namespace, network, runtime, container sandboxing, multi-tenancy |
| 5 | [Artifact Repository and Image Security](artifact-repository-and-image-security.md) | Image scanning, signing, trusted registries, SBOMs, minimal images |
| 6 | [Workload and Application Code Security](workload-and-application-code-security.md) | Secure coding, SAST/DAST, dependency management, secret management |

---

## Key Concepts at a Glance

### The 4Cs of Cloud Native Security

```
+---------------------------------------------+
|                   CLOUD                      |
|  +---------------------------------------+  |
|  |              CLUSTER                  |  |
|  |  +---------------------------------+  |  |
|  |  |           CONTAINER             |  |  |
|  |  |  +---------------------------+  |  |  |
|  |  |  |          CODE             |  |  |  |
|  |  |  +---------------------------+  |  |  |
|  |  +---------------------------------+  |  |
|  +---------------------------------------+  |
+---------------------------------------------+
```

Each layer builds on the security of the layer beneath it. A vulnerability at the Cloud layer cannot be addressed by controls at the Code layer alone.

### Cloud Provider and Infrastructure Security

- **Shared responsibility model** -- the cloud provider secures the infrastructure; you secure what runs on it
- Identity and Access Management (IAM), network segmentation (VPC), encryption at rest and in transit
- Node-level OS hardening and CIS Benchmarks

### Controls and Frameworks

- **Preventive controls** stop threats before they occur (e.g., admission controllers)
- **Detective controls** identify threats that have occurred (e.g., audit logging)
- **Corrective controls** remediate threats after detection (e.g., automated rollback)
- Frameworks: NIST CSF, CIS Kubernetes Benchmarks, SOC 2, ISO 27001, PCI DSS

### Isolation Techniques

- **Namespace isolation** -- logical separation of resources within a cluster
- **Network isolation** -- Kubernetes NetworkPolicies to restrict pod-to-pod traffic
- **Runtime isolation** -- seccomp, AppArmor, SELinux profiles
- **Container sandboxing** -- gVisor, Kata Containers for stronger workload isolation
- **Multi-tenancy** -- soft tenancy (namespaces) vs. hard tenancy (separate clusters)

### Artifact Repository and Image Security

- Image scanning for known vulnerabilities (Trivy, Grype)
- Image signing and verification (cosign, Notary)
- Minimal base images (distroless, scratch) to reduce attack surface
- Software Bill of Materials (SBOM) for supply chain transparency

### Workload and Application Code Security

- Static Application Security Testing (SAST) and Dynamic Application Security Testing (DAST)
- Dependency scanning and software composition analysis
- Secret management -- never hardcode secrets; use Kubernetes Secrets or external vaults
- 12-factor app principles applied to security

---

## How This Domain Maps to the Exam

| Weight | Focus Area |
|--------|------------|
| High | Understanding the 4Cs model and which controls belong to which layer |
| High | Shared responsibility model and cloud provider security |
| Medium | Security controls classification (preventive, detective, corrective) |
| Medium | Isolation techniques and when to use each |
| Medium | Image security best practices and supply chain security |
| Lower | Specific compliance framework details (high-level understanding sufficient) |

---

## Related Labs

| Lab | Description |
|-----|-------------|
| [Lab: Namespace Isolation](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) | Practice creating isolated namespaces with RBAC and NetworkPolicies |
| [Lab: Image Scanning](../../labs/01-cloud-native-security/lab-02-image-security.md) | Scan container images with Trivy and analyze results |
| [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) | Implement network segmentation between pods |
| [Lab: Runtime Security](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) | Apply seccomp and AppArmor profiles to pods |
| [Lab: Image Signing](../../labs/01-cloud-native-security/lab-02-image-security.md) | Sign and verify container images with cosign |

---

## Study Resources

- [Kubernetes Documentation: Overview of Cloud Native Security](https://kubernetes.io/docs/concepts/security/overview/)
- [Kubernetes Documentation: Security](https://kubernetes.io/docs/concepts/security/)
- [CNCF Cloud Native Security Whitepaper](https://github.com/cncf/tag-security/blob/main/community/resources/security-whitepaper/v2/cloud-native-security-whitepaper.md)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [CNCF Software Supply Chain Best Practices](https://github.com/cncf/tag-security/blob/main/community/resources/supply-chain-security/supply-chain-security-paper/CNCF_SSCP_v1.pdf)

---

## Exam Tips

1. **Know the 4Cs cold.** Be able to classify any security control into the correct layer (Cloud, Cluster, Container, Code).
2. **Understand the shared responsibility model.** Know what the cloud provider handles vs. what the cluster operator handles vs. what the developer handles.
3. **Differentiate control types.** For any given scenario, identify whether a preventive, detective, or corrective control is appropriate.
4. **Think defense in depth.** Questions often test whether you understand that multiple layers of security are required -- no single control is sufficient.
5. **Focus on Kubernetes-native controls first.** NetworkPolicies, RBAC, SecurityContext, and admission controllers are heavily tested.
