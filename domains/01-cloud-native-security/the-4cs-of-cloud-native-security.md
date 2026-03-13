# The 4Cs of Cloud Native Security

## Overview

The **4Cs of Cloud Native Security** is the foundational security model for Kubernetes and cloud native environments. The four layers -- **Cloud, Cluster, Container, and Code** -- represent a defense-in-depth approach where each layer builds upon and depends on the security of the layer beneath it. This model is central to the KCSA exam and you must be able to classify security controls into the correct layer.

The key principle: **you cannot address security weaknesses in an outer layer by adding controls to an inner layer.** If the Cloud layer is insecure, no amount of Code-level security will protect your workloads.

## Key Topics

### The Layered Security Model

```
+=====================================================+
|                      CLOUD                          |
|  Cloud provider infrastructure, IAM, networking,    |
|  physical security, encryption services             |
|  +===============================================+  |
|  |                  CLUSTER                      |  |
|  |  Kubernetes API, RBAC, admission controllers, |  |
|  |  etcd encryption, network policies, audit log |  |
|  |  +=========================================+  |  |
|  |  |               CONTAINER                 |  |  |
|  |  |  Image scanning, runtime security,      |  |  |
|  |  |  read-only filesystems, non-root users  |  |  |
|  |  |  +===================================+  |  |  |
|  |  |  |              CODE                  |  |  |  |
|  |  |  |  TLS, input validation, secret     |  |  |  |
|  |  |  |  management, dependency scanning   |  |  |  |
|  |  |  +===================================+  |  |  |
|  |  +=========================================+  |  |
|  +===============================================+  |
+=====================================================+
```

Each layer **nests** inside the one above it. Security at any layer depends on the security of all outer layers being properly configured.

---

### Layer 1: Cloud

The **Cloud** layer is the outermost layer and represents the underlying infrastructure provided by your cloud provider (AWS, GCP, Azure) or your on-premises data center.

**Security responsibilities at the Cloud layer:**

- **Identity and Access Management (IAM)** -- control who can access cloud resources and what actions they can perform
- **Network security** -- VPCs, subnets, security groups, firewalls
- **Encryption** -- encryption at rest (disk encryption, KMS) and in transit (TLS)
- **Physical security** -- data center access controls (cloud provider responsibility)
- **Compute security** -- VM hardening, OS patching, secure boot
- **Storage security** -- bucket policies, access controls, encryption
- **Audit and logging** -- CloudTrail (AWS), Cloud Audit Logs (GCP), Azure Activity Log

**Example -- Restricting access to cloud resources with IAM (AWS):**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "eks:DescribeCluster",
        "eks:ListClusters"
      ],
      "Resource": "arn:aws:eks:us-west-2:123456789012:cluster/my-cluster"
    },
    {
      "Effect": "Deny",
      "Action": [
        "eks:DeleteCluster"
      ],
      "Resource": "*"
    }
  ]
}
```

> **Exam tip:** If a question asks about VPC configuration, IAM policies, or cloud provider encryption services, the answer belongs to the **Cloud** layer.

---

### Layer 2: Cluster

The **Cluster** layer covers the Kubernetes cluster itself -- its components, configuration, and the security mechanisms built into Kubernetes.

**Security responsibilities at the Cluster layer:**

- **API Server security** -- authentication, authorization, admission control
- **RBAC (Role-Based Access Control)** -- fine-grained permissions for users and service accounts
- **Network Policies** -- controlling pod-to-pod and pod-to-external traffic
- **etcd encryption** -- encrypting secrets at rest in the cluster datastore
- **Admission controllers** -- validating and mutating requests before they are persisted
- **Audit logging** -- recording all API server requests
- **Secrets management** -- Kubernetes Secrets with encryption at rest
- **Pod Security Standards** -- enforcing security baselines for pods

**Example -- RBAC Role restricting access to pods in a namespace:**

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: production
  name: pod-reader
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "watch", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-pods
  namespace: production
subjects:
- kind: User
  name: jane
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
```

**Example -- Network Policy denying all ingress by default:**

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress
```

> **Exam tip:** RBAC, Network Policies, admission controllers, and etcd encryption are **Cluster** layer controls. Do not confuse them with Cloud or Container layer.

---

### Layer 3: Container

The **Container** layer focuses on the security of container images and the runtime configuration of containers.

**Security responsibilities at the Container layer:**

- **Image scanning** -- scanning images for known CVEs before deployment
- **Minimal base images** -- using distroless or scratch images to reduce attack surface
- **Non-root users** -- running containers as non-root
- **Read-only root filesystems** -- preventing runtime modification of container filesystems
- **Image signing and verification** -- ensuring images come from trusted sources
- **SecurityContext** -- configuring Linux capabilities, privilege escalation, seccomp profiles
- **Resource limits** -- preventing resource exhaustion attacks

**Example -- Secure Pod SecurityContext:**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: myregistry.io/myapp:v1.2.3@sha256:abc123...
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      limits:
        memory: "128Mi"
        cpu: "500m"
      requests:
        memory: "64Mi"
        cpu: "250m"
```

> **Exam tip:** Image scanning, SecurityContext fields, running as non-root, and read-only filesystems are **Container** layer controls.

---

### Layer 4: Code

The **Code** layer is the innermost layer and represents the application code, its dependencies, and how it handles data.

**Security responsibilities at the Code layer:**

- **TLS for all communication** -- enforcing encrypted connections between services
- **Input validation** -- preventing injection attacks (SQL injection, XSS)
- **Secret management** -- not hardcoding secrets; using environment variables or mounted secrets
- **Dependency scanning** -- checking third-party libraries for known vulnerabilities
- **Static analysis (SAST)** -- scanning source code for security flaws
- **Dynamic analysis (DAST)** -- testing running applications for vulnerabilities
- **Least privilege** -- limiting application permissions to only what is needed
- **Authentication and authorization** -- implementing proper auth in application logic

**Example -- Go application enforcing TLS:**

```go
package main

import (
    "crypto/tls"
    "log"
    "net/http"
)

func main() {
    tlsConfig := &tls.Config{
        MinVersion: tls.VersionTLS13,
    }
    server := &http.Server{
        Addr:      ":8443",
        TLSConfig: tlsConfig,
    }
    log.Fatal(server.ListenAndServeTLS("server.crt", "server.key"))
}
```

**Example -- Avoiding hardcoded secrets (reading from environment):**

```python
import os

# WRONG: hardcoded secret
# db_password = "supersecret123"

# RIGHT: read from environment (injected from Kubernetes Secret)
db_password = os.environ.get("DB_PASSWORD")
if not db_password:
    raise RuntimeError("DB_PASSWORD environment variable not set")
```

> **Exam tip:** TLS configuration in application code, dependency scanning, SAST/DAST, and input validation are **Code** layer controls.

---

### How the Layers Interact: Defense in Depth

The 4Cs model enforces **defense in depth** -- the principle that multiple independent layers of security are more effective than any single layer alone.

```
Threat: Attacker exploits application vulnerability
  |
  v
CODE:     Input validation blocks malicious input          [1st defense]
  |       (if bypassed...)
  v
CONTAINER: Read-only filesystem prevents file writes       [2nd defense]
  |        Non-root user limits damage
  |        (if bypassed...)
  v
CLUSTER:  Network Policy limits lateral movement           [3rd defense]
  |       RBAC prevents access to other resources
  |       (if bypassed...)
  v
CLOUD:    VPC segmentation contains blast radius           [4th defense]
          IAM prevents access to other cloud services
```

**Each layer compensates for potential failures in the layers above it.**

---

### Quick Reference: Security Controls by Layer

| Layer | Controls |
|-------|----------|
| **Cloud** | IAM, VPC, Security Groups, KMS/Encryption, CloudTrail, Physical Security, OS Patching |
| **Cluster** | RBAC, Network Policies, Admission Controllers, etcd Encryption, Audit Logging, Pod Security Standards, Secrets Management |
| **Container** | Image Scanning, Minimal Images, Non-root, Read-only FS, SecurityContext, Capabilities, Resource Limits, Image Signing |
| **Code** | TLS, Input Validation, SAST/DAST, Dependency Scanning, Secret Management in Code, Authentication/Authorization Logic |

---

## Practice Example

**Scenario:** Your organization is deploying a payment processing application on Kubernetes. The security team asks you to identify which security controls belong to which 4C layer.

**Requirements and their layer classification:**

| Requirement | 4C Layer | Implementation |
|-------------|----------|----------------|
| Only authorized team members can access the cloud account | Cloud | IAM policies with MFA |
| The Kubernetes API server is only accessible from the corporate network | Cluster | API server `--authorized-networks` flag |
| Payment pod cannot communicate with the internet directly | Cluster | NetworkPolicy with egress restrictions |
| Container images must be scanned before deployment | Container | Trivy scanning in CI/CD pipeline |
| Application containers run as non-root | Container | `securityContext.runAsNonRoot: true` |
| All service-to-service communication uses mTLS | Code | Implement mTLS or use a service mesh |
| Application validates all payment input | Code | Input validation in application logic |
| Database credentials are not hardcoded | Code | Read from Kubernetes Secrets via env vars |
| etcd data is encrypted at rest | Cluster | EncryptionConfiguration for API server |
| Node OS is hardened per CIS benchmark | Cloud | CIS benchmark compliance on node OS |

---

## Key Points to Remember

1. **The 4Cs are Cloud, Cluster, Container, Code** -- from outermost to innermost. Each inner layer depends on the security of the outer layers.

2. **Security weaknesses in an outer layer cannot be fixed by inner layer controls.** If the Cloud layer is misconfigured, Container-level security cannot compensate.

3. **RBAC and Network Policies are Cluster-layer controls**, not Cloud or Container layer. This is a common exam question trap.

4. **Image scanning and SecurityContext are Container-layer controls.** Do not confuse image scanning (Container) with dependency scanning (Code).

5. **TLS, input validation, and SAST/DAST are Code-layer controls.** Even though TLS operates at the network level, configuring TLS in your application is a Code responsibility.

6. **Defense in depth means multiple layers of security working together.** The exam tests whether you understand that each layer adds protection independently.

7. **The shared responsibility model spans the 4Cs.** Cloud providers handle parts of the Cloud layer; the organization handles Cluster, Container, and Code layers (and some Cloud layer responsibilities).

---

## Study Resources

- [Kubernetes Documentation: Overview of Cloud Native Security](https://kubernetes.io/docs/concepts/security/overview/)
- [Kubernetes Documentation: The 4C's of Cloud Native Security](https://kubernetes.io/docs/concepts/security/overview/#the-4c-s-of-cloud-native-security)
- [CNCF Cloud Native Security Whitepaper](https://github.com/cncf/tag-security/blob/main/community/resources/security-whitepaper/v2/cloud-native-security-whitepaper.md)
- [Kubernetes Security Best Practices](https://kubernetes.io/docs/concepts/security/)

---

## Hands-On Practice

- [Lab: Namespace Isolation](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Practice isolating workloads using namespaces and RBAC
- [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Implement network segmentation at the Cluster layer
- [Lab: Runtime Security](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Apply Container-layer security controls with SecurityContext
- [Lab: Image Scanning](../../labs/01-cloud-native-security/lab-02-image-security.md) -- Scan images for vulnerabilities at the Container layer
