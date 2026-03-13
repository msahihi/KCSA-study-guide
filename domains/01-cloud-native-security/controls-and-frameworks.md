# Controls and Frameworks

## Overview

Security controls and frameworks provide the structured approach to implementing, measuring, and auditing security in cloud native environments. **Controls** are the specific mechanisms used to protect systems (preventive, detective, and corrective), while **frameworks** provide the overarching guidance and benchmarks that organizations follow to achieve a consistent security posture. For the KCSA exam, you must understand how to classify controls by type, how key frameworks like NIST CSF and CIS Benchmarks apply to Kubernetes, and how compliance standards relate to cloud native security.

Understanding controls and frameworks moves security from ad-hoc practices to systematic, auditable, and repeatable processes -- a critical requirement for production Kubernetes environments.

## Key Topics

### Security Controls: Types and Classification

Security controls are categorized by **when** they act relative to a security incident:

```
  Timeline of a Security Incident
  ================================

  BEFORE              DURING              AFTER
  incident            incident            incident
     |                   |                   |
     v                   v                   v
+-----------+     +------------+     +------------+
| PREVENTIVE|     | DETECTIVE  |     | CORRECTIVE |
|  CONTROLS |     |  CONTROLS  |     |  CONTROLS  |
+-----------+     +------------+     +------------+
| Stop the  |     | Identify   |     | Remediate  |
| threat    |     | the threat |     | the damage |
| from      |     | when it    |     | and restore|
| occurring |     | occurs     |     | normal ops |
+-----------+     +------------+     +------------+
```

---

#### Preventive Controls

**Preventive controls** stop security incidents before they happen. They are the first line of defense and reduce the attack surface.

**Kubernetes examples of preventive controls:**

| Control | Description |
|---------|-------------|
| **RBAC** | Restricts who can perform actions on cluster resources |
| **Network Policies** | Blocks unauthorized network communication between pods |
| **Admission Controllers** | Validates or rejects requests before they are persisted |
| **Pod Security Standards** | Enforces security baselines on pod configurations |
| **Image Allow Lists** | Restricts which container registries/images can be used |
| **Resource Quotas** | Prevents resource exhaustion by limiting consumption |

**Example -- OPA Gatekeeper constraint preventing privileged containers (preventive):**

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPPrivilegedContainer
metadata:
  name: prevent-privileged-containers
spec:
  match:
    kinds:
    - apiGroups: [""]
      kinds: ["Pod"]
    excludedNamespaces:
    - kube-system
  parameters: {}
```

**Example -- Pod Security Standard enforcement (preventive):**

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

---

#### Detective Controls

**Detective controls** identify security incidents that are occurring or have already occurred. They provide visibility into the security state of the environment.

**Kubernetes examples of detective controls:**

| Control | Description |
|---------|-------------|
| **Audit Logging** | Records all API server requests for review |
| **Falco** | Runtime threat detection for containers and Kubernetes |
| **Image Scanning** | Detects known vulnerabilities in container images |
| **Log Monitoring** | Analyzes logs for suspicious activity patterns |
| **kube-bench** | Detects CIS benchmark compliance violations |
| **Network monitoring** | Detects anomalous network traffic patterns |

**Example -- Kubernetes audit policy (detective):**

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
# Log all requests to secrets at the Metadata level
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets"]

# Log pod creation/deletion at RequestResponse level
- level: RequestResponse
  resources:
  - group: ""
    resources: ["pods"]
  verbs: ["create", "delete"]

# Log all failed authentication attempts
- level: Metadata
  nonResourceURLs:
  - "/api*"
  - "/version"
  omitStages:
  - RequestReceived
```

**Example -- Falco rule detecting shell in container (detective):**

```yaml
- rule: Terminal shell in container
  desc: A shell was used as the entrypoint/exec point into a container
  condition: >
    spawned_process and container and
    shell_procs and proc.tty != 0 and
    container_entrypoint
  output: >
    A shell was spawned in a container with an attached terminal
    (user=%user.name container=%container.name shell=%proc.name
     parent=%proc.pname cmdline=%proc.cmdline terminal=%proc.tty)
  priority: NOTICE
  tags: [container, shell, mitre_execution]
```

---

#### Corrective Controls

**Corrective controls** remediate the impact of a security incident after it has been detected. They restore the system to a secure state.

**Kubernetes examples of corrective controls:**

| Control | Description |
|---------|-------------|
| **Automated rollback** | Reverting a deployment to a known-good version |
| **Network quarantine** | Isolating compromised pods via NetworkPolicy updates |
| **Certificate rotation** | Replacing compromised TLS certificates |
| **Node drain and replacement** | Removing compromised nodes from the cluster |
| **Secret rotation** | Rotating credentials that may have been exposed |
| **Incident response playbooks** | Documented procedures for handling incidents |

**Example -- Automated rollback on failed deployment (corrective):**

```bash
# Rollback a deployment to the previous revision
kubectl rollout undo deployment/my-app -n production

# Rollback to a specific revision
kubectl rollout undo deployment/my-app -n production --to-revision=3

# Verify rollback status
kubectl rollout status deployment/my-app -n production
```

**Example -- Network quarantine of a compromised pod (corrective):**

```yaml
# Apply a NetworkPolicy that isolates the compromised pod
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: quarantine-compromised-pod
  namespace: production
spec:
  podSelector:
    matchLabels:
      quarantine: "true"
  policyTypes:
  - Ingress
  - Egress
  # Empty ingress and egress = deny all traffic
```

```bash
# Label the compromised pod for quarantine
kubectl label pod compromised-pod-xyz quarantine=true -n production
```

---

### NIST Cybersecurity Framework (CSF) and Cloud Native

The **NIST Cybersecurity Framework** provides a structured approach to managing cybersecurity risk. It consists of five core functions that map directly to cloud native security practices:

```
+----------+    +-----------+    +---------+    +----------+    +---------+
| IDENTIFY |    |  PROTECT  |    | DETECT  |    | RESPOND  |    | RECOVER |
+----------+    +-----------+    +---------+    +----------+    +---------+
| Asset     |    | Access     |    | Monitor  |    | Response  |    | Recovery |
| management|    | control    |    | anomalies|    | planning  |    | planning |
| Risk      |    | Data       |    | Continuous|   | Comms     |    | Improve- |
| assessment|    | security   |    | monitoring|   | Analysis  |    | ments    |
| Governance|    | Maintenance|    | Detection |   | Mitigation|    |          |
+----------+    +-----------+    +---------+    +----------+    +---------+
```

**Mapping NIST CSF to Kubernetes:**

| NIST Function | Kubernetes Implementation |
|---------------|--------------------------|
| **Identify** | Inventory all clusters, namespaces, workloads, and service accounts; classify data sensitivity; document network flows |
| **Protect** | RBAC, Network Policies, Pod Security Standards, admission controllers, encryption, image signing |
| **Detect** | Audit logging, Falco runtime detection, image scanning, kube-bench, log aggregation and alerting |
| **Respond** | Incident response runbooks, automated rollback, pod quarantine, certificate rotation, forensic evidence collection |
| **Recover** | Disaster recovery plans, backup/restore procedures (etcd snapshots), post-incident reviews, chaos engineering |

---

### CIS Benchmarks for Kubernetes

The **CIS Kubernetes Benchmark** is a set of security configuration recommendations developed by the Center for Internet Security. It is the most widely adopted benchmark for Kubernetes hardening.

**CIS Benchmark structure (v1.8 for Kubernetes 1.27+):**

| Section | Area | Example Checks |
|---------|------|----------------|
| 1 | Control Plane Components | API server flags, controller manager, scheduler |
| 2 | etcd | Peer/client TLS, file permissions |
| 3 | Control Plane Configuration | Authentication, authorization, admission |
| 4 | Worker Nodes | kubelet config, file permissions |
| 5 | Policies | RBAC, Pod Security, Network Policies, Secrets |

**Scoring levels:**

- **Level 1 (L1)** -- Essential security settings that can be implemented without significant performance impact. Suitable for all environments.
- **Level 2 (L2)** -- Enhanced security settings that may reduce functionality or performance. Recommended for high-security environments.

**Running CIS benchmarks with kube-bench:**

```bash
# Install and run kube-bench
# Run all checks
kube-bench run

# Run only control plane checks
kube-bench run --targets master

# Run only worker node checks
kube-bench run --targets node

# Run only policy checks
kube-bench run --targets policies

# Output in JSON format for automation
kube-bench run --json > cis-results.json
```

**Example CIS check results:**

```
[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600
[PASS] 1.1.2 Ensure that the API server pod specification file ownership is set to root:root
[FAIL] 1.1.3 Ensure that the controller manager pod specification file permissions are set to 600
[PASS] 1.1.4 Ensure that the controller manager pod specification file ownership is set to root:root

== Summary total ==
43 checks PASS
10 checks FAIL
11 checks WARN
0 checks INFO
```

---

### Security Baselines

A **security baseline** is the minimum set of security controls that must be applied to all workloads in a cluster. Kubernetes provides built-in support for security baselines through **Pod Security Standards (PSS)**.

**The three Pod Security Standards profiles:**

| Profile | Description | Use Case |
|---------|-------------|----------|
| **Privileged** | Unrestricted; allows all configurations | System-level workloads (CNI, storage drivers) |
| **Baseline** | Minimally restrictive; prevents known privilege escalations | General-purpose workloads |
| **Restricted** | Heavily restricted; follows hardening best practices | Security-sensitive workloads |

**Example -- Applying security baselines per namespace:**

```yaml
# Restricted baseline for production
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted

---
# Baseline for development
apiVersion: v1
kind: Namespace
metadata:
  name: development
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted

---
# Privileged for system workloads
apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
  labels:
    pod-security.kubernetes.io/enforce: privileged
```

> **Exam tip:** Know the three Pod Security Standards profiles (Privileged, Baseline, Restricted) and the three enforcement modes (enforce, audit, warn).

---

### Compliance Standards Overview

Several compliance standards apply to cloud native environments. The KCSA exam expects a high-level understanding of how these standards relate to Kubernetes security:

#### SOC 2 (Service Organization Control 2)

- Focuses on five **Trust Service Criteria**: Security, Availability, Processing Integrity, Confidentiality, Privacy
- Requires audit logging, access controls, encryption, incident response
- **Kubernetes relevance:** RBAC, audit logs, encryption at rest/in transit, network segmentation

#### ISO 27001

- International standard for **Information Security Management Systems (ISMS)**
- Requires risk assessment, security policies, asset management, access control
- **Kubernetes relevance:** documented security policies, regular risk assessments, access control via RBAC, asset inventory of clusters and workloads

#### PCI DSS (Payment Card Industry Data Security Standard)

- Required for organizations handling credit card data
- Mandates network segmentation, encryption, access control, vulnerability management, monitoring
- **Kubernetes relevance:** Network Policies for segmentation, TLS for encryption, RBAC for access, image scanning for vulnerability management, audit logging for monitoring

#### HIPAA (Health Insurance Portability and Accountability Act)

- Required for organizations handling protected health information (PHI)
- Mandates access controls, audit controls, transmission security, integrity controls
- **Kubernetes relevance:** RBAC, audit logging, TLS/mTLS, encryption at rest

**Mapping compliance requirements to Kubernetes controls:**

| Requirement | SOC 2 | ISO 27001 | PCI DSS | Kubernetes Control |
|-------------|-------|-----------|---------|-------------------|
| Access control | Yes | Yes | Yes | RBAC, Service Accounts |
| Audit logging | Yes | Yes | Yes | API audit logging |
| Encryption at rest | Yes | Yes | Yes | etcd encryption, KMS |
| Encryption in transit | Yes | Yes | Yes | TLS, mTLS, service mesh |
| Network segmentation | - | Yes | Yes | NetworkPolicies |
| Vulnerability management | Yes | Yes | Yes | Image scanning, patching |
| Incident response | Yes | Yes | Yes | Alerting, runbooks, rollback |

---

## Practice Example

**Scenario:** A financial services company is deploying a Kubernetes-based payment processing platform. They need to implement security controls aligned with PCI DSS and be able to demonstrate compliance through audits.

**Step 1 -- Implement preventive controls:**

```yaml
# Admission controller: block images from untrusted registries
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sAllowedRepos
metadata:
  name: require-trusted-registry
spec:
  match:
    kinds:
    - apiGroups: [""]
      kinds: ["Pod"]
    namespaces: ["payment-processing"]
  parameters:
    repos:
    - "registry.company.com/"
    - "gcr.io/distroless/"
```

**Step 2 -- Implement detective controls:**

```yaml
# Audit policy for PCI DSS compliance
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
# Log all access to payment-related namespaces
- level: RequestResponse
  namespaces: ["payment-processing"]
  resources:
  - group: ""
    resources: ["pods", "services", "secrets", "configmaps"]
  - group: "apps"
    resources: ["deployments", "replicasets"]

# Log all RBAC changes
- level: RequestResponse
  resources:
  - group: "rbac.authorization.k8s.io"
    resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]

# Log authentication failures
- level: Metadata
  nonResourceURLs:
  - "/api*"
```

**Step 3 -- Implement corrective controls:**

```bash
#!/bin/bash
# incident-response.sh -- Automated corrective response

# Quarantine compromised pod
kubectl label pod "$POD_NAME" -n payment-processing quarantine=true

# Apply quarantine network policy (blocks all ingress/egress)
kubectl apply -f quarantine-netpol.yaml

# Capture forensic data before termination
kubectl logs "$POD_NAME" -n payment-processing > "/forensics/${POD_NAME}.log"
kubectl describe pod "$POD_NAME" -n payment-processing > "/forensics/${POD_NAME}-describe.txt"

# Scale down the compromised deployment
kubectl scale deployment "$DEPLOYMENT_NAME" -n payment-processing --replicas=0

# Notify security team
curl -X POST "$SLACK_WEBHOOK" -d '{"text":"Security incident: Pod quarantined in payment-processing namespace"}'
```

**Step 4 -- Validate with CIS benchmark:**

```bash
# Run CIS benchmark and export results for compliance audit
kube-bench run --json | jq '.Controls[] | {id: .id, text: .text, tests: [.tests[].results[] | select(.status == "FAIL") | {test_number: .test_number, test_desc: .test_desc}]}' > cis-audit-report.json
```

---

## Key Points to Remember

1. **Three types of security controls:** **Preventive** (stops threats before they happen), **Detective** (identifies threats during or after), **Corrective** (remediates after detection). Know examples of each in Kubernetes.

2. **Admission controllers are preventive controls.** They validate or mutate requests before resources are created. OPA Gatekeeper and Kyverno are popular policy engines.

3. **Audit logging is the primary detective control in Kubernetes.** The API server audit policy controls what gets logged. Falco extends detection to runtime behavior.

4. **NIST CSF has five functions: Identify, Protect, Detect, Respond, Recover.** Each maps to specific Kubernetes security practices.

5. **CIS Kubernetes Benchmark** is the gold standard for cluster hardening. Use **kube-bench** to validate compliance. Know the difference between Level 1 (essential) and Level 2 (enhanced) checks.

6. **Pod Security Standards provide three profiles:** Privileged, Baseline, and Restricted. Applied per-namespace with three enforcement modes: enforce, audit, and warn.

7. **Compliance standards (SOC 2, ISO 27001, PCI DSS) all require common Kubernetes controls:** RBAC, audit logging, encryption, network segmentation, and vulnerability management. The exam tests high-level mapping, not detailed compliance requirements.

---

## Study Resources

- [Kubernetes Documentation: Audit](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes Documentation: Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Kubernetes Documentation: Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [kube-bench GitHub Repository](https://github.com/aquasecurity/kube-bench)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [OPA Gatekeeper](https://open-policy-agent.github.io/gatekeeper/)
- [Falco - Runtime Security](https://falco.org/docs/)

---

## Hands-On Practice

- [Lab: Namespace Isolation](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Apply Pod Security Standards as security baselines to namespaces
- [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Implement preventive network controls
- [Lab: Runtime Security](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Configure detective controls with audit logging and Falco
- [Lab: Image Scanning](../../labs/01-cloud-native-security/lab-02-image-security.md) -- Implement detective image scanning controls in a pipeline
