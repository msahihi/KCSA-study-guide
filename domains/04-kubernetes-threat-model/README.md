# Domain 4: Kubernetes Threat Model (16%)

## Domain Overview

The Kubernetes Threat Model domain accounts for **16% of the KCSA exam** and focuses on understanding how attackers target Kubernetes environments. This domain requires you to think like an adversary -- identifying attack surfaces, understanding threat vectors, and applying structured threat modeling methodologies to Kubernetes architectures.

A strong grasp of this domain means you can identify where trust boundaries exist, how data flows through a cluster, and what specific attack techniques adversaries use to compromise Kubernetes workloads. You must also understand the defensive measures that counter each category of threat.

## Topics Covered

| Topic | File | Weight Focus |
|-------|------|--------------|
| Kubernetes Trust Boundaries and Data Flow | [trust-boundaries-and-data-flow.md](trust-boundaries-and-data-flow.md) | Understanding trust zones, data flow diagrams, STRIDE model |
| Persistence | [persistence.md](persistence.md) | Attacker techniques for maintaining access in clusters |
| Denial of Service | [denial-of-service.md](denial-of-service.md) | Resource exhaustion attacks and defensive controls |
| Malicious Code Execution and Compromised Applications in Containers | [malicious-code-and-compromised-containers.md](malicious-code-and-compromised-containers.md) | Supply chain attacks, container breakouts, runtime detection |
| Attacker on the Network | [attacker-on-the-network.md](attacker-on-the-network.md) | Network-level attacks, interception, and encryption |
| Access to Sensitive Data | [access-to-sensitive-data.md](access-to-sensitive-data.md) | Secret exposure, etcd encryption, data protection |
| Privilege Escalation | [privilege-escalation.md](privilege-escalation.md) | Escalation paths, RBAC abuse, pod security |

## Key Concepts for This Domain

### Threat Modeling Methodology

The KCSA exam expects familiarity with structured threat modeling approaches applied to Kubernetes:

- **STRIDE** -- Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege
- **Attack Trees** -- Hierarchical breakdown of attack paths against Kubernetes components
- **Threat Actors** -- External attackers, malicious insiders, compromised workloads, supply chain adversaries

### The Kubernetes Attack Surface

```
                    +-----------------------+
                    |   External Attacker   |
                    +-----------+-----------+
                                |
                    +-----------v-----------+
                    |    Ingress / LB       |  <-- Internet-facing
                    +-----------+-----------+
                                |
          +---------------------+---------------------+
          |                     |                     |
+---------v--------+  +--------v--------+  +---------v--------+
|   API Server     |  |   Pod Network   |  |   Node Access    |
| (Authentication, |  | (East-West      |  | (SSH, Kubelet    |
|  Authorization)  |  |  Traffic)       |  |  API)            |
+--------+---------+  +--------+--------+  +---------+--------+
         |                     |                      |
+--------v---------+  +-------v--------+   +---------v--------+
|   etcd           |  |  Containers    |   |  Host Filesystem |
|   (Secrets,      |  |  (Runtime      |   |  (Volumes,       |
|    State)        |  |   Exploits)    |   |   Credentials)   |
+------------------+  +----------------+   +------------------+
```

### Threat Categories at a Glance

1. **Persistence** -- How attackers maintain foothold after initial compromise (backdoor pods, CronJobs, webhooks)
2. **Denial of Service** -- Exhausting cluster resources to disrupt availability (resource bombs, API flooding)
3. **Malicious Code** -- Running unauthorized code via compromised images or container breakouts
4. **Network Attacks** -- Intercepting or manipulating traffic between pods, nodes, and services
5. **Sensitive Data Access** -- Stealing secrets, tokens, and configuration from etcd, environment variables, or volumes
6. **Privilege Escalation** -- Moving from low-privilege container to node-level or cluster-admin access

## Exam Preparation Strategy

1. **Understand the attacker mindset** -- For each component (API server, kubelet, etcd, pods), ask "What would an attacker target here?"
2. **Map attacks to defenses** -- Every attack technique has corresponding Kubernetes-native or ecosystem defenses
3. **Know the Kubernetes Threat Matrix** -- Microsoft's Threat Matrix for Kubernetes organizes tactics and techniques (similar to MITRE ATT&CK)
4. **Practice identifying misconfiguration** -- Many threats exploit default or overly permissive configurations
5. **Relate to real CVEs** -- Understanding past Kubernetes CVEs helps contextualize threat categories

## Reference Architecture: Defense in Depth

```
Layer 1: External (Firewall, WAF, DDoS protection)
    |
Layer 2: Ingress (TLS termination, rate limiting, authentication)
    |
Layer 3: API Server (AuthN, AuthZ, Admission Control)
    |
Layer 4: Cluster (Network Policies, Pod Security Standards)
    |
Layer 5: Workload (Container isolation, resource limits, runtime security)
    |
Layer 6: Data (Encryption at rest, secret management, audit logging)
```

## Study Resources

- [Kubernetes Threat Model (Official)](https://github.com/kubernetes/sig-security/blob/main/sig-security-docs/papers/kubernetes-threat-model/kubernetes-threat-model.md)
- [CNCF Cloud Native Security Whitepaper](https://github.com/cncf/tag-security/blob/main/community/resources/security-whitepaper/v2/cloud-native-security-whitepaper.md)
- [Microsoft Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/)
- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)

## Labs

Hands-on exercises for this domain are available in [../../labs/04-kubernetes-threat-model/](../../labs/04-kubernetes-threat-model/).
