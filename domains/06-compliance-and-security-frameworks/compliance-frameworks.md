# Compliance Frameworks

## Overview

Compliance frameworks provide structured sets of controls and requirements that organizations must implement to meet regulatory, industry, or security standards. In the context of Kubernetes (v1.30.x), these frameworks define specific expectations around cluster configuration, access control, data protection, audit logging, and runtime security. Understanding how Kubernetes-native controls map to compliance requirements is essential for the KCSA exam.

## Key Topics

### CIS Benchmarks for Kubernetes

The **Center for Internet Security (CIS)** publishes the CIS Kubernetes Benchmark, a consensus-driven security configuration guide with over 200 checks organized by component.

- **Control Plane Components** -- Checks for the API server, controller manager, scheduler, and etcd
  - API server flags: `--anonymous-auth=false`, `--authorization-mode=RBAC,Node`, `--audit-log-path`, `--encryption-provider-config`
  - etcd: TLS client certificates, `--peer-auto-tls=false`
  - Controller manager: `--use-service-account-credentials=true`
- **Worker Node Configuration** -- kubelet settings, file permissions, certificate rotation
  - kubelet: `--anonymous-auth=false`, `--authorization-mode=Webhook`, `--read-only-port=0`
  - File permissions on `/etc/kubernetes/manifests/`, `/var/lib/kubelet/config.yaml`
- **Policies** -- RBAC, Pod Security Standards, NetworkPolicies, resource limits
- **Scoring** -- Each check is scored (failure = non-compliant) or not scored (best practice recommendation)

**Tool: kube-bench** runs CIS Benchmark checks automatically:

```bash
# Run the full CIS Benchmark against a cluster
kube-bench run

# Run checks for a specific component
kube-bench run --targets master
kube-bench run --targets node
kube-bench run --targets etcd

# Output in JSON format for integration with other tools
kube-bench run --json
```

### NIST SP 800-190: Application Container Security Guide

**NIST Special Publication 800-190** is the foundational U.S. government guide for container security. It addresses risks across five areas:

- **Image risks** -- Vulnerabilities in image layers, misconfigured images, embedded secrets, untrusted base images
- **Registry risks** -- Insecure connections to registries, stale images, insufficient access control
- **Orchestrator risks** -- Unrestricted administrative access, unauthorized traffic between containers, mixing sensitivity levels
- **Container risks** -- Runtime vulnerabilities, unbounded network access, insecure container runtime configurations
- **Host OS risks** -- Large attack surface, shared kernel vulnerabilities, improper user access

**Key Kubernetes mappings:**

| NIST 800-190 Recommendation | Kubernetes Control |
|---|---|
| Use minimal base images | Distroless or scratch-based images |
| Scan images for vulnerabilities | Trivy, Grype in CI/CD pipelines |
| Restrict orchestrator access | RBAC with least-privilege roles |
| Limit inter-container traffic | NetworkPolicies (default deny) |
| Use read-only filesystems | `securityContext.readOnlyRootFilesystem: true` |
| Isolate sensitive workloads | Namespaces, taints/tolerations, dedicated node pools |

### NIST Cybersecurity Framework (CSF)

The **NIST CSF** organizes security activities into five core functions:

1. **Identify** -- Asset management, risk assessment (know what runs in your cluster)
2. **Protect** -- Access control, data security, secure configuration (RBAC, encryption, Pod Security)
3. **Detect** -- Continuous monitoring, anomaly detection (Falco, audit logs)
4. **Respond** -- Incident response planning, communications, mitigation
5. **Recover** -- Recovery planning, improvements, backup/restore

Each function maps to Kubernetes capabilities:

- **Identify**: Namespace inventory, resource labeling, SBOM generation
- **Protect**: RBAC, NetworkPolicies, encryption at rest (`EncryptionConfiguration`), Pod Security Admission
- **Detect**: Kubernetes audit logs, Falco runtime detection, Prometheus alerting
- **Respond**: Automated incident response with Falco + serverless functions, pod isolation via NetworkPolicy
- **Recover**: etcd backup/restore, GitOps-based redeployment, velero for persistent volume backup

### SOC 2 (Service Organization Control 2)

**SOC 2** defines trust service criteria across five principles:

- **Security** -- Protection against unauthorized access
- **Availability** -- System uptime and performance
- **Processing Integrity** -- Accurate and complete processing
- **Confidentiality** -- Protection of sensitive information
- **Privacy** -- Personal information handling

**Kubernetes-relevant SOC 2 controls:**

- **Access control**: RBAC policies, OIDC integration, short-lived certificates
- **Change management**: GitOps audit trails, admission webhooks preventing unapproved changes
- **Monitoring**: Centralized logging (audit logs shipped to SIEM), alerting on anomalies
- **Encryption**: TLS for all API communication, encryption at rest for etcd, Secrets encryption
- **Incident response**: Documented runbooks, automated alerting, forensic pod isolation

### ISO 27001

**ISO 27001** is an international standard for information security management systems (ISMS). It specifies a risk-based approach to implementing security controls from Annex A.

**Key controls applicable to Kubernetes:**

- **A.9 Access Control** -- RBAC, service account management, OIDC authentication
- **A.10 Cryptography** -- TLS for in-transit encryption, encryption at rest, key management
- **A.12 Operations Security** -- Change management (GitOps), logging, vulnerability management
- **A.13 Communications Security** -- NetworkPolicies, service mesh mTLS, ingress TLS termination
- **A.14 System Acquisition** -- Secure development lifecycle, image scanning in CI/CD
- **A.18 Compliance** -- Regular CIS benchmark scans, audit log retention

### PCI DSS (Payment Card Industry Data Security Standard)

**PCI DSS** applies to any organization handling payment card data. Version 4.0 has 12 principal requirements.

**Kubernetes-specific considerations:**

- **Requirement 1 (Network Security)**: NetworkPolicies to segment the Cardholder Data Environment (CDE), deny-all default policies
- **Requirement 2 (Secure Configurations)**: CIS Benchmark compliance, Pod Security Standards (Restricted profile)
- **Requirement 3 (Protect Stored Data)**: etcd encryption at rest, Secrets management with external KMS
- **Requirement 6 (Secure Applications)**: Image vulnerability scanning, admission control blocking critical CVEs
- **Requirement 7 (Restrict Access)**: RBAC with least-privilege, namespace-scoped roles
- **Requirement 8 (Authentication)**: OIDC/LDAP integration, no shared service accounts, certificate rotation
- **Requirement 10 (Logging and Monitoring)**: Kubernetes audit logging at `RequestResponse` level, SIEM integration
- **Requirement 11 (Security Testing)**: Regular penetration testing of cluster, automated compliance scanning

### HIPAA (Health Insurance Portability and Accountability Act)

**HIPAA** applies to organizations handling Protected Health Information (PHI).

**Kubernetes controls for HIPAA compliance:**

- **Access Controls (Technical Safeguard)**: RBAC, namespace isolation for PHI workloads, unique user identification via OIDC
- **Audit Controls**: Kubernetes audit logging enabled, log immutability, minimum 6-year retention
- **Integrity Controls**: Read-only filesystems, image signing and verification, admission webhooks
- **Transmission Security**: Mandatory TLS, service mesh with mTLS (Istio/Linkerd), encrypted ingress
- **Encryption at Rest**: etcd encryption via `EncryptionConfiguration`, encrypted PersistentVolumes

### Compliance as Code

**Compliance as code** is the practice of expressing compliance requirements as machine-readable policies that are automatically enforced.

- **Policy as Code engines**:
  - **OPA/Gatekeeper** -- Rego-based policies enforced via admission webhooks
  - **Kyverno** -- Kubernetes-native policies using YAML syntax
- **Benefits**:
  - Version-controlled compliance rules in Git
  - Automated enforcement at admission time
  - Continuous compliance validation (not just point-in-time audits)
  - Consistent enforcement across all clusters
- **Example workflow**: Compliance requirement -> policy code -> Git commit -> policy sync to cluster -> admission webhook enforcement -> audit report generation

### Audit Readiness

Preparing a Kubernetes environment for compliance audits involves:

- **Evidence collection**: Audit logs, RBAC role bindings, NetworkPolicy definitions, encryption configuration
- **Continuous compliance monitoring**: Scheduled kube-bench and kubescape scans with stored reports
- **Documentation**: Architecture diagrams showing security boundaries, data flow diagrams, RBAC matrices
- **Gap analysis**: Comparing current state against the target framework's controls

### Compliance Tooling

| Tool | Purpose | Framework Coverage |
|------|---------|-------------------|
| **kube-bench** | CIS Benchmark scanning | CIS Kubernetes Benchmark |
| **kubescape** | Multi-framework compliance scanning | CIS, NSA-CISA, MITRE ATT&CK, custom |
| **Trivy** | Vulnerability and misconfiguration scanning | CIS, custom policies |
| **Polaris** | Best practice validation | Kubernetes best practices |
| **Prowler** | Cloud and Kubernetes security assessment | CIS, PCI DSS, HIPAA, SOC 2 |

## Practice Example

**Scenario**: Your organization must demonstrate CIS Benchmark compliance for a Kubernetes cluster handling sensitive financial data. You need to automate compliance scanning and enforce remediation through policy.

**Step 1: Run kube-bench to identify gaps**

```bash
# Run CIS Benchmark scan and output results
kube-bench run --targets master,node,etcd,policies --json > cis-results.json

# Example output snippet (abbreviated)
# {
#   "Controls": [{
#     "id": "1.2.1",
#     "text": "Ensure that the --anonymous-auth argument is set to false",
#     "tests": {...},
#     "status": "FAIL"
#   }]
# }
```

**Step 2: Run kubescape for multi-framework scanning**

```bash
# Scan against the CIS framework
kubescape scan framework cis-v1.23-t1.0.1 --format json --output cis-report.json

# Scan against the NSA-CISA hardening guide
kubescape scan framework nsa --format json --output nsa-report.json

# Scan a specific namespace
kubescape scan framework cis-v1.23-t1.0.1 --include-namespaces production
```

**Step 3: Enforce a CIS requirement via Kyverno policy**

```yaml
# kyverno-policy-readonly-rootfs.yaml
# CIS 5.2.4: Minimize the admission of containers with readOnlyRootFilesystem set to false
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-readonly-rootfs
  annotations:
    policies.kyverno.io/title: Require Read-Only Root Filesystem
    policies.kyverno.io/category: CIS Benchmark
    policies.kyverno.io/description: >-
      Containers must use a read-only root filesystem to prevent
      runtime modification of binaries and configuration files.
      Maps to CIS Benchmark control 5.2.4.
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: require-readonly-rootfs
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: >-
          A read-only root filesystem is required. Set
          securityContext.readOnlyRootFilesystem to true for all containers.
        pattern:
          spec:
            containers:
              - securityContext:
                  readOnlyRootFilesystem: true
```

**Step 4: Configure Kubernetes audit logging for compliance evidence**

```yaml
# audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Log all requests to Secrets at the Metadata level (do not log request/response bodies)
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]
  # Log all changes to RBAC resources at RequestResponse level
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]
  # Log pod creation, modification, and deletion
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods"]
    verbs: ["create", "update", "patch", "delete"]
  # Catch-all: log all other requests at the Metadata level
  - level: Metadata
    omitStages:
      - RequestReceived
```

## Key Points to Remember

1. **CIS Kubernetes Benchmark** is the most widely referenced compliance standard for Kubernetes cluster configuration -- tools like **kube-bench** automate its checks against control plane, worker node, and policy requirements.

2. **NIST SP 800-190** specifically addresses container security across five risk areas: images, registries, orchestrators, containers, and host OS -- it is the primary U.S. government reference for container security.

3. **Compliance as code** means encoding compliance requirements as enforceable policies (OPA/Gatekeeper, Kyverno) that are version-controlled, automatically applied, and continuously validated -- this replaces manual, point-in-time audits.

4. **PCI DSS** requires network segmentation (NetworkPolicies), strong access control (RBAC), encryption (TLS + at-rest), and comprehensive audit logging for any Kubernetes cluster in the cardholder data environment.

5. **Kubescape** is a multi-framework scanner that can evaluate clusters against CIS, NSA-CISA, and MITRE ATT&CK frameworks in a single tool -- it provides risk scores and remediation guidance.

6. **Audit logging** is required by virtually every compliance framework -- Kubernetes audit policies should be configured to capture security-relevant events (RBAC changes, Secret access, pod lifecycle) at the appropriate verbosity level.

7. **NIST CSF's five functions** (Identify, Protect, Detect, Respond, Recover) provide a universal lens for mapping Kubernetes security controls to any compliance framework.

## Study Resources

- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [NIST SP 800-190: Application Container Security Guide](https://csrc.nist.gov/publications/detail/sp/800-190/final)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [Kubernetes Audit Logging Documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes Encryption at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [kube-bench GitHub Repository](https://github.com/aquasecurity/kube-bench)
- [kubescape Documentation](https://kubescape.io/docs/)
- [OPA Gatekeeper Documentation](https://open-policy-agent.github.io/gatekeeper/website/docs/)
- [Kyverno Documentation](https://kyverno.io/docs/)
- [PCI DSS v4.0 Summary](https://www.pcisecuritystandards.org/document_library/)

## Hands-On Practice

Complete the practical exercises in the labs directory:

- [Labs: Compliance and Security Frameworks](../../labs/06-compliance-and-security-frameworks/)
