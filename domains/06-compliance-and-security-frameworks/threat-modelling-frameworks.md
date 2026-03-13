# Threat Modelling Frameworks

## Overview

Threat modeling is a structured process for identifying, categorizing, and prioritizing potential security threats to a system. In the Kubernetes context, threat modeling encompasses every layer -- from container images and the orchestration control plane to network communication and persistent storage. The KCSA exam expects you to understand established threat modeling methodologies and how to apply them specifically to Kubernetes architectures.

## Key Topics

### STRIDE

**STRIDE** is a threat classification model developed by Microsoft. Each letter represents a category of threat:

| Category | Threat Description | Kubernetes Example |
|----------|-------------------|-------------------|
| **S**poofing | Impersonating another identity | Stolen ServiceAccount token used to authenticate to the API server |
| **T**ampering | Unauthorized modification of data | Modifying a running container's filesystem to inject malicious code |
| **R**epudiation | Denying an action occurred | Disabling audit logging so malicious API calls cannot be traced |
| **I**nformation Disclosure | Exposing data to unauthorized parties | Secrets stored as plain base64 in etcd without encryption at rest |
| **D**enial of Service | Making a service unavailable | Pod without resource limits consuming all node CPU/memory |
| **E**levation of Privilege | Gaining higher access than authorized | Container escape via privileged container to gain host root access |

**Applying STRIDE to Kubernetes:**

- Map each Kubernetes component (API server, kubelet, etcd, scheduler, container runtime) against all six STRIDE categories
- Identify which threats apply to each component
- Determine existing mitigations (RBAC, TLS, NetworkPolicies, Pod Security)
- Document gaps and residual risk

### DREAD

**DREAD** is a risk assessment model used to score and prioritize threats. Each factor is rated on a scale (typically 1-10):

- **D**amage Potential -- How severe is the impact?
- **R**eproducibility -- How easy is it to reproduce the attack?
- **E**xploitability -- How easy is it to exploit?
- **A**ffected Users -- How many users/systems are affected?
- **D**iscoverability -- How easy is it to discover the vulnerability?

**Example: Scoring an exposed Kubernetes Dashboard**

| Factor | Score | Reasoning |
|--------|-------|-----------|
| Damage | 9 | Full cluster access, arbitrary pod creation |
| Reproducibility | 8 | Consistently exploitable via network access |
| Exploitability | 9 | Default dashboard often has no authentication |
| Affected Users | 10 | All workloads in the cluster |
| Discoverability | 7 | Easily found by port scanning |
| **Average** | **8.6** | **Critical -- immediate remediation required** |

### PASTA (Process for Attack Simulation and Threat Analysis)

**PASTA** is a seven-stage, risk-centric threat modeling methodology:

1. **Define Objectives** -- Identify business goals and security requirements for the Kubernetes deployment
2. **Define Technical Scope** -- Map the Kubernetes architecture (control plane, worker nodes, networking, storage, external integrations)
3. **Application Decomposition** -- Break down into components: API server, kubelet, etcd, container runtime, ingress controllers, service mesh, storage backends
4. **Threat Analysis** -- Identify relevant threat agents and attack vectors using threat intelligence
5. **Vulnerability Analysis** -- Scan for known vulnerabilities in cluster components, container images, and configurations (CVEs, CIS Benchmark failures)
6. **Attack Modeling** -- Build attack trees and simulate attack paths (e.g., compromised pod -> lateral movement -> control plane access)
7. **Risk and Impact Analysis** -- Quantify risk, prioritize mitigations, map to compliance requirements

### Attack Trees

**Attack trees** model threats hierarchically, with the attacker's goal as the root node and the methods to achieve it as child nodes.

```
Root: Gain Cluster Admin Access
|
+-- Exploit API Server
|   +-- Steal kubeconfig file from developer laptop
|   +-- Exploit unauthenticated API server endpoint
|   +-- Compromise OIDC identity provider
|
+-- Exploit Kubelet
|   +-- Access kubelet read-only port (10255)
|   +-- Exploit kubelet API (10250) with stolen certificate
|
+-- Escape Container to Host
|   +-- Use privileged container to mount host filesystem
|   +-- Exploit kernel vulnerability from container
|   +-- Abuse hostPID/hostNetwork namespace sharing
|
+-- Compromise etcd Directly
    +-- Access etcd without TLS client certificate
    +-- Exploit exposed etcd port (2379)
    +-- Read etcd backup files with Secrets data
```

Each path in the tree represents an attack vector that must be assessed for likelihood and impact. Leaf nodes represent specific techniques that can be mapped to mitigations.

### MITRE ATT&CK for Containers

The **MITRE ATT&CK framework** catalogs real-world adversary tactics and techniques. The **Containers matrix** includes tactics specific to container and orchestration environments:

| Tactic | Description | Kubernetes Techniques |
|--------|-------------|----------------------|
| **Initial Access** | Gaining entry to the environment | Exposed dashboard, compromised image in registry, exploiting external-facing service |
| **Execution** | Running malicious code | Exec into container (`kubectl exec`), deploy malicious pod, sidecar injection |
| **Persistence** | Maintaining access | Create new ServiceAccount, backdoor container image, DaemonSet deployment, CronJob |
| **Privilege Escalation** | Gaining elevated access | Privileged container, hostPath mount, node access via pod, token theft |
| **Defense Evasion** | Avoiding detection | Delete events/logs, deploy to kube-system namespace, impersonate service accounts |
| **Credential Access** | Stealing credentials | Access Kubernetes Secrets, steal ServiceAccount tokens, read cloud metadata API |
| **Discovery** | Understanding the environment | List pods/services/namespaces, query API server, DNS enumeration |
| **Lateral Movement** | Moving between components | Access other pods via cluster network, exploit service mesh, cloud credential abuse |
| **Impact** | Disruption or destruction | Delete resources, crypto mining, data exfiltration, ransomware on PVs |

**Key MITRE ATT&CK techniques for the exam:**

- **T1610**: Deploy Container -- adversary deploys a new container for execution
- **T1611**: Escape to Host -- container escape via privileged access or kernel exploit
- **T1552.007**: Container API -- accessing Kubernetes API or cloud metadata for credentials
- **T1613**: Container and Resource Discovery -- enumerating Kubernetes resources

### The Kubernetes Threat Matrix (Microsoft)

Microsoft published the **Kubernetes Threat Matrix** mapping MITRE ATT&CK tactics to Kubernetes-specific techniques. It covers:

- **Initial Access**: Compromised images in registry, kubeconfig credential theft, exposed sensitive interfaces (dashboard, kubelet, etcd)
- **Execution**: `exec` into container, new container deployment, sidecar injection, SSH to pod
- **Persistence**: Backdoored image, writable hostPath mount, Kubernetes CronJob, malicious admission controller
- **Privilege Escalation**: Privileged container, cluster-admin binding, hostPath mount to node filesystem
- **Defense Evasion**: Clear container logs, deploy in kube-system namespace, pod/container name similarity to system pods
- **Credential Access**: List Kubernetes Secrets, mount ServiceAccount token, access cloud identity services from pod
- **Discovery**: Access Kubernetes API, list services and namespaces, access kubelet API
- **Lateral Movement**: Access cloud resources via pod service account, cluster internal networking, application-layer compromise
- **Impact**: Data destruction, resource hijacking (cryptomining), denial of service

### Identifying Threats in Kubernetes Architecture

When threat modeling a Kubernetes environment, systematically evaluate each component:

- **External Entry Points**: Ingress controllers, LoadBalancer services, NodePort services, API server endpoint
- **Control Plane**: API server authentication/authorization, etcd data protection, scheduler/controller manager access
- **Worker Nodes**: kubelet security, container runtime isolation, host filesystem protection
- **Pod-Level**: Container image integrity, SecurityContext, ServiceAccount token exposure, inter-pod communication
- **Data Plane**: NetworkPolicy gaps, east-west traffic visibility, DNS-based service discovery abuse
- **Storage**: PersistentVolume access controls, Secrets in etcd, hostPath volume risks
- **Supply Chain**: Base image provenance, CI/CD pipeline integrity, third-party dependency risks

### Risk Assessment and Prioritization

After identifying threats, prioritize them using:

- **Likelihood x Impact** matrix:
  - **Critical**: High likelihood + High impact -- address immediately
  - **High**: High likelihood + Medium impact, or Medium likelihood + High impact
  - **Medium**: Medium likelihood + Medium impact
  - **Low**: Low likelihood + Low impact -- accept or defer

- **Factors to consider**:
  - Is the component internet-facing?
  - Does it handle sensitive data (Secrets, PII, financial data)?
  - What is the blast radius if compromised?
  - Are there existing compensating controls?
  - Does the threat map to a known CVE or active exploit?

### Threat Modeling Process Steps

A practical Kubernetes threat modeling process:

1. **Scope**: Define the system boundaries (single cluster, multi-cluster, hybrid cloud)
2. **Diagram**: Create architecture diagrams showing data flows, trust boundaries, and components
3. **Identify**: Apply STRIDE or MITRE ATT&CK to each component and data flow
4. **Analyze**: Assess likelihood and impact for each identified threat
5. **Mitigate**: Define controls (RBAC, NetworkPolicy, Pod Security, encryption, monitoring)
6. **Validate**: Test mitigations through penetration testing or red team exercises
7. **Document**: Record the threat model, assumptions, decisions, and residual risks
8. **Iterate**: Update the threat model as the architecture evolves

### Documenting Threat Models

A well-documented threat model includes:

- **System description** and architecture diagrams
- **Data flow diagrams** showing trust boundaries
- **Threat inventory** with classification (STRIDE/MITRE)
- **Risk ratings** for each threat (likelihood, impact, overall score)
- **Existing mitigations** and their effectiveness
- **Recommended actions** with priority and ownership
- **Residual risks** that are accepted with justification
- **Review schedule** for updating the threat model

## Practice Example

**Scenario**: You are conducting a threat model for a Kubernetes cluster running a payment processing application. Apply STRIDE to the API server component and document the threats.

**API Server STRIDE Analysis:**

```
Component: Kubernetes API Server (kube-apiserver)
Exposure: Internal network + authorized external access via kubectl

+------------------+-----------------------------------------------+-------------------------------+
| STRIDE Category  | Threat                                        | Mitigation                    |
+------------------+-----------------------------------------------+-------------------------------+
| Spoofing         | Attacker uses stolen kubeconfig or             | - OIDC with short-lived       |
|                  | ServiceAccount token to authenticate           |   tokens                     |
|                  |                                                | - Disable static token auth   |
|                  |                                                | - Audit log authentication    |
|                  |                                                |   events                     |
+------------------+-----------------------------------------------+-------------------------------+
| Tampering        | Unauthorized modification of Kubernetes        | - RBAC with least-privilege   |
|                  | resources (Deployments, ConfigMaps,            | - Admission webhooks          |
|                  | NetworkPolicies)                               |   (validating)               |
|                  |                                                | - Audit logging at            |
|                  |                                                |   RequestResponse level       |
+------------------+-----------------------------------------------+-------------------------------+
| Repudiation      | Malicious actor performs actions without        | - Enable audit logging        |
|                  | audit trail                                    | - Ship logs to immutable      |
|                  |                                                |   SIEM/log store             |
|                  |                                                | - Require unique identities   |
+------------------+-----------------------------------------------+-------------------------------+
| Info Disclosure  | Secrets readable via API, etcd data exposed    | - Encryption at rest for etcd |
|                  |                                                | - TLS for all API traffic     |
|                  |                                                | - RBAC restricting Secret     |
|                  |                                                |   access                     |
+------------------+-----------------------------------------------+-------------------------------+
| Denial of        | API server overwhelmed by excessive requests   | - API Priority and Fairness   |
| Service          |                                                |   (APF)                      |
|                  |                                                | - --max-requests-inflight     |
|                  |                                                | - Rate limiting               |
|                  |                                                | - ResourceQuotas per NS       |
+------------------+-----------------------------------------------+-------------------------------+
| Elevation of     | Low-privilege user escalates to cluster-admin   | - RBAC: no wildcard           |
| Privilege        | via RBAC misconfiguration or privilege          |   permissions                |
|                  | escalation vulnerability                       | - Pod Security Admission      |
|                  |                                                |   (Restricted profile)       |
|                  |                                                | - Disable auto-mount of SA    |
|                  |                                                |   tokens                     |
+------------------+-----------------------------------------------+-------------------------------+
```

**Kubernetes Threat Matrix mapping for this scenario:**

```yaml
# Example: Falco rule to detect MITRE ATT&CK T1552.007 - Kubernetes Secret Access
# Detects when a ServiceAccount lists or reads Secrets in the payment namespace
- rule: Unauthorized Secret Access in Payment Namespace
  desc: >
    Detect access to Kubernetes Secrets in the payment namespace
    by ServiceAccounts not explicitly authorized.
    Maps to MITRE ATT&CK T1552.007 (Container API).
  condition: >
    kevt and
    ka.target.namespace = "payment" and
    ka.target.resource = "secrets" and
    ka.verb in (get, list, watch) and
    not ka.user.name in (payment-app-sa, payment-controller-sa)
  output: >
    Unauthorized Secret access in payment namespace
    (user=%ka.user.name verb=%ka.verb resource=%ka.target.name
    namespace=%ka.target.namespace)
  priority: WARNING
  tags: [k8s, secrets, mitre_credential_access, T1552.007]
```

## Key Points to Remember

1. **STRIDE** classifies threats into six categories (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) -- apply it to each Kubernetes component to systematically identify threats.

2. **MITRE ATT&CK for Containers** maps real-world adversary tactics and techniques to container environments -- it is the most comprehensive catalog of container-specific attack patterns and is essential for understanding how attackers actually operate.

3. The **Kubernetes Threat Matrix** (Microsoft) extends MITRE ATT&CK with Kubernetes-specific techniques across all nine tactics from Initial Access to Impact -- know the key techniques like privileged container escape, ServiceAccount token theft, and backdoored images.

4. **Attack trees** visualize the hierarchy of attack paths from a root goal to specific techniques -- they help identify which paths are highest risk and which mitigations block the most attack vectors.

5. **PASTA** is a seven-stage risk-centric methodology that moves from business objectives through technical decomposition to attack simulation -- it is more comprehensive than STRIDE alone and incorporates threat intelligence.

6. **Risk prioritization** should consider both likelihood and impact -- internet-facing components with access to sensitive data (e.g., exposed API server with cluster-admin access) are highest priority.

7. Threat models are **living documents** -- they must be updated whenever the architecture changes, new components are added, or new threat intelligence emerges. A one-time threat model quickly becomes stale.

## Study Resources

- [MITRE ATT&CK Containers Matrix](https://attack.mitre.org/matrices/enterprise/containers/)
- [Microsoft Kubernetes Threat Matrix](https://www.microsoft.com/en-us/security/blog/2021/03/23/secure-containerized-environments-with-updated-threat-matrix-for-kubernetes/)
- [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling)
- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [Kubernetes API Server Audit Logging](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Falco Rules Documentation](https://falco.org/docs/rules/)
- [STRIDE Threat Model (Microsoft)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)

## Hands-On Practice

Complete the practical exercises in the labs directory:

- [Labs: Compliance and Security Frameworks](../../labs/06-compliance-and-security-frameworks/)
