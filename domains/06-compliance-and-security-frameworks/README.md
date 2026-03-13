# Domain 6: Compliance and Security Frameworks (10%)

## Domain Overview

This domain covers the compliance standards, threat modeling methodologies, supply chain security requirements, and automation tooling that underpin a secure Kubernetes environment. With a 10% weight on the KCSA exam, this domain tests your understanding of how organizations map Kubernetes security controls to regulatory and industry frameworks, systematically identify and prioritize threats, enforce supply chain integrity, and leverage automation to maintain continuous compliance at scale.

## Topics Covered

| Topic | Description | Study File |
|-------|-------------|------------|
| **Compliance Frameworks** | Industry and regulatory standards (CIS Benchmarks, NIST, SOC 2, ISO 27001, PCI DSS, HIPAA) and how they apply to Kubernetes | [compliance-frameworks.md](compliance-frameworks.md) |
| **Threat Modelling Frameworks** | STRIDE, DREAD, PASTA, MITRE ATT&CK for Containers, and the Kubernetes Threat Matrix | [threat-modelling-frameworks.md](threat-modelling-frameworks.md) |
| **Supply Chain Compliance** | SLSA levels, SBOM standards (SPDX, CycloneDX), provenance, attestation, and regulatory requirements | [supply-chain-compliance.md](supply-chain-compliance.md) |
| **Automation and Tooling** | CI/CD pipeline security, policy as code, GitOps security, scanning tools, and remediation automation | [automation-and-tooling.md](automation-and-tooling.md) |

## Exam Weight Breakdown

The 10% allocation for this domain typically spans these focus areas:

- **Compliance Frameworks (~3%)** -- Knowing which frameworks exist, what they require, and how Kubernetes controls satisfy specific requirements.
- **Threat Modelling Frameworks (~3%)** -- Understanding threat modeling methodologies and how to apply them to Kubernetes architectures.
- **Supply Chain Compliance (~2%)** -- SLSA, SBOMs, provenance, and regulatory mandates around software supply chain security.
- **Automation and Tooling (~2%)** -- Tools and practices for automating compliance checks, security scanning, and policy enforcement.

## Key Concepts at a Glance

### Compliance Frameworks

Organizations running Kubernetes must demonstrate compliance with standards such as CIS Benchmarks for Kubernetes, NIST SP 800-190, SOC 2, ISO 27001, PCI DSS, and HIPAA. Each framework has specific controls that map to Kubernetes configurations -- RBAC settings, network policies, encryption at rest, audit logging, and more. Tools like **kube-bench** and **kubescape** automate compliance checking against these benchmarks.

### Threat Modelling Frameworks

Threat modeling is the process of systematically identifying, categorizing, and prioritizing potential threats to a system. For Kubernetes, this involves frameworks like **STRIDE** (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege), **MITRE ATT&CK for Containers**, and the **Kubernetes Threat Matrix** published by Microsoft. Effective threat modeling considers every layer: container images, the orchestration plane, network, and persistent storage.

### Supply Chain Compliance

Modern regulations (such as U.S. Executive Order 14028) mandate supply chain transparency. The **SLSA** (Supply-chain Levels for Software Artifacts) framework defines maturity levels for build integrity. **SBOMs** (Software Bill of Materials) in SPDX or CycloneDX format inventory every component in a container image. Attestation frameworks like **in-toto** provide cryptographic proof of each step in the build pipeline.

### Automation and Tooling

Manual compliance is not sustainable at Kubernetes scale. Organizations use **policy as code** (OPA/Gatekeeper, Kyverno) to enforce security standards at admission time, **GitOps** (ArgoCD, Flux) for auditable deployments, and scanning tools (**Trivy**, **Falco**, **kube-bench**, **kubescape**) for continuous vulnerability and compliance assessment. CI/CD pipelines embed security gates -- image scanning, signature verification, and policy checks -- to shift security left.

## Study Path

1. Start with [Compliance Frameworks](compliance-frameworks.md) to understand the regulatory landscape.
2. Move to [Threat Modelling Frameworks](threat-modelling-frameworks.md) to learn how to identify and prioritize threats.
3. Study [Supply Chain Compliance](supply-chain-compliance.md) for provenance, SBOMs, and attestation.
4. Finish with [Automation and Tooling](automation-and-tooling.md) to learn how everything is enforced in practice.
5. Complete the hands-on labs in [../../labs/06-compliance-and-security-frameworks/](../../labs/06-compliance-and-security-frameworks/).

## Hands-On Labs

Practical exercises for this domain are available at:

- [Labs: Compliance and Security Frameworks](../../labs/06-compliance-and-security-frameworks/)

## Official References

- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [NIST SP 800-190: Application Container Security Guide](https://csrc.nist.gov/publications/detail/sp/800-190/final)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [MITRE ATT&CK for Containers](https://attack.mitre.org/matrices/enterprise/containers/)
- [SLSA Framework](https://slsa.dev/)
- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [Open Policy Agent / Gatekeeper](https://open-policy-agent.github.io/gatekeeper/)
- [Kyverno](https://kyverno.io/docs/)
