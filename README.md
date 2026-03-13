# KCSA Study Guide

A comprehensive study guide for the **Kubernetes and Cloud Native Security Associate (KCSA)** certification exam, offered by the Cloud Native Computing Foundation (CNCF) and the Linux Foundation.

---

## Overview of KCSA Certification

The KCSA certification demonstrates a candidate's foundational knowledge and skills in security technologies and practices within the Kubernetes and cloud native ecosystem. It covers a broad range of topics including cluster component security, threat modeling, platform security, and compliance frameworks.

| Detail             | Info                          |
|--------------------|-------------------------------|
| **Exam Format**    | Multiple Choice               |
| **Questions**      | 60                            |
| **Duration**       | 90 minutes                    |
| **Passing Score**  | 75%                           |
| **K8s Version**    | v1.30.x (2025/2026 cycle)    |
| **Certification**  | Valid for 2 years             |

## Who Should Take This Exam

- Cloud engineers and DevOps practitioners looking to validate their Kubernetes security knowledge
- Security professionals expanding into cloud native environments
- Developers who build and deploy applications on Kubernetes and want to understand security best practices
- Anyone preparing for more advanced certifications such as the CKS (Certified Kubernetes Security Specialist)

## About This Guide

This repository is structured to align directly with the six domains of the official KCSA exam curriculum. Each domain has its own directory containing detailed notes on every topic, along with practical labs and mock exam questions to reinforce learning. The goal is to provide a single, well-organized resource that covers everything you need to pass the KCSA exam.

## What's in This Directory

| Resource | Description |
|----------|-------------|
| [KCSA_CHEATSHEET.md](KCSA_CHEATSHEET.md) | Quick-reference cheatsheet with key commands, concepts, and definitions |
| [domains/](domains/) | In-depth notes organized by exam domain and topic |
| [labs/](labs/) | Hands-on lab exercises mapped to each domain |
| [mock-questions/](mock-questions/) | Practice exam sets in the style of the real KCSA exam |

---

## Topics Covered

### Domain 1 -- Overview of Cloud Native Security (14%)

[Domain README](domains/01-cloud-native-security/README.md)

- [The 4Cs of Cloud Native Security](domains/01-cloud-native-security/the-4cs-of-cloud-native-security.md)
- [Cloud Provider and Infrastructure Security](domains/01-cloud-native-security/cloud-provider-and-infrastructure-security.md)
- [Controls and Frameworks](domains/01-cloud-native-security/controls-and-frameworks.md)
- [Isolation Techniques](domains/01-cloud-native-security/isolation-techniques.md)
- [Artifact Repository and Image Security](domains/01-cloud-native-security/artifact-repository-and-image-security.md)
- [Workload and Application Code Security](domains/01-cloud-native-security/workload-and-application-code-security.md)

### Domain 2 -- Kubernetes Cluster Component Security (22%)

[Domain README](domains/02-cluster-component-security/README.md)

- [API Server](domains/02-cluster-component-security/api-server.md)
- [Controller Manager](domains/02-cluster-component-security/controller-manager.md)
- [Scheduler](domains/02-cluster-component-security/scheduler.md)
- [Kubelet](domains/02-cluster-component-security/kubelet.md)
- [Container Runtime](domains/02-cluster-component-security/container-runtime.md)
- [KubeProxy](domains/02-cluster-component-security/kubeproxy.md)
- [Pod](domains/02-cluster-component-security/pod.md)
- [Etcd](domains/02-cluster-component-security/etcd.md)
- [Container Networking](domains/02-cluster-component-security/container-networking.md)
- [Client Security](domains/02-cluster-component-security/client-security.md)
- [Storage](domains/02-cluster-component-security/storage.md)

### Domain 3 -- Kubernetes Security Fundamentals (22%)

[Domain README](domains/03-kubernetes-security-fundamentals/README.md)

- [Pod Security Standards](domains/03-kubernetes-security-fundamentals/pod-security-standards.md)
- [Pod Security Admissions](domains/03-kubernetes-security-fundamentals/pod-security-admissions.md)
- [Authentication](domains/03-kubernetes-security-fundamentals/authentication.md)
- [Authorization](domains/03-kubernetes-security-fundamentals/authorization.md)
- [Secrets](domains/03-kubernetes-security-fundamentals/secrets.md)
- [Isolation and Segmentation](domains/03-kubernetes-security-fundamentals/isolation-and-segmentation.md)
- [Audit Logging](domains/03-kubernetes-security-fundamentals/audit-logging.md)
- [Network Policy](domains/03-kubernetes-security-fundamentals/network-policy.md)

### Domain 4 -- Kubernetes Threat Model (16%)

[Domain README](domains/04-kubernetes-threat-model/README.md)

- [Kubernetes Trust Boundaries and Data Flow](domains/04-kubernetes-threat-model/trust-boundaries-and-data-flow.md)
- [Persistence](domains/04-kubernetes-threat-model/persistence.md)
- [Denial of Service](domains/04-kubernetes-threat-model/denial-of-service.md)
- [Malicious Code Execution and Compromised Applications in Containers](domains/04-kubernetes-threat-model/malicious-code-and-compromised-containers.md)
- [Attacker on the Network](domains/04-kubernetes-threat-model/attacker-on-the-network.md)
- [Access to Sensitive Data](domains/04-kubernetes-threat-model/access-to-sensitive-data.md)
- [Privilege Escalation](domains/04-kubernetes-threat-model/privilege-escalation.md)

### Domain 5 -- Platform Security (16%)

[Domain README](domains/05-platform-security/README.md)

- [Supply Chain Security](domains/05-platform-security/supply-chain-security.md)
- [Image Repository](domains/05-platform-security/image-repository.md)
- [Observability](domains/05-platform-security/observability.md)
- [Service Mesh](domains/05-platform-security/service-mesh.md)
- [PKI](domains/05-platform-security/pki.md)
- [Connectivity](domains/05-platform-security/connectivity.md)
- [Admission Control](domains/05-platform-security/admission-control.md)

### Domain 6 -- Compliance and Security Frameworks (10%)

[Domain README](domains/06-compliance-and-security-frameworks/README.md)

- [Compliance Frameworks](domains/06-compliance-and-security-frameworks/compliance-frameworks.md)
- [Threat Modelling Frameworks](domains/06-compliance-and-security-frameworks/threat-modelling-frameworks.md)
- [Supply Chain Compliance](domains/06-compliance-and-security-frameworks/supply-chain-compliance.md)
- [Automation and Tooling](domains/06-compliance-and-security-frameworks/automation-and-tooling.md)

---

## Getting Started

### Prerequisites

- Basic understanding of Kubernetes concepts (Pods, Deployments, Services, Namespaces)
- Familiarity with Linux command-line operations
- A working knowledge of containers and container runtimes (Docker or containerd)
- General understanding of networking fundamentals (TCP/IP, DNS, TLS)

### Quick Start Path

1. Read the [KCSA Cheatsheet](KCSA_CHEATSHEET.md) for a high-level overview of all domains.
2. Work through each domain in order, starting with [Domain 1](domains/01-cloud-native-security/README.md).
3. Complete the labs in [labs/](labs/) to get hands-on practice.
4. Test yourself with the mock exams in [mock-questions/](mock-questions/).

### Recommended Study Approach

1. **Week 1-2:** Domains 1 and 6 -- these are the lighter-weight domains (14% + 10%) and provide important foundational context.
2. **Week 3-4:** Domains 2 and 3 -- these are the heaviest domains (22% each) and cover cluster component security and security fundamentals.
3. **Week 5:** Domains 4 and 5 -- threat modeling and platform security (16% each).
4. **Week 6:** Review, labs, and mock exams. Focus on areas where you scored lowest.

### Lab Environment Setup

You will need a local Kubernetes cluster to work through the labs. Any of the following options will work:

**Option 1: kind (recommended)**

kind (Kubernetes IN Docker) is lightweight and fast. It runs Kubernetes clusters inside Docker containers.

```bash
# Install kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/$(uname -s | tr '[:upper:]' '[:lower:]')/$(uname -m)/kubectl"
chmod +x kubectl
sudo mv kubectl /usr/local/bin/

# Install kind
# On macOS:
brew install kind
# On Linux:
curl -Lo ./kind https://kind.sigs.k8s.io/dl/latest/kind-linux-amd64
chmod +x ./kind
sudo mv ./kind /usr/local/bin/kind

# Create a cluster
kind create cluster --name kcsa-lab

# Verify the cluster is running
kubectl cluster-info --context kind-kcsa-lab
kubectl get nodes
```

**Option 2: minikube**

```bash
# Install minikube
# On macOS:
brew install minikube
# On Linux:
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube

# Start a cluster
minikube start --kubernetes-version=v1.30.0

# Verify
kubectl get nodes
```

**Option 3: Cloud provider free tier**

- **Google Cloud (GKE):** Free tier includes a small GKE Autopilot cluster.
- **AWS (EKS):** Use the AWS free tier with a small EKS cluster.
- **Azure (AKS):** Azure free account provides credits to run an AKS cluster.

> Note: For the KCSA exam, a local kind or minikube cluster is sufficient for all labs in this guide.

---

## Mock Exams

Practice exams designed to simulate the real KCSA exam experience:

- [Mock Exam Set 1](mock-questions/mock-exam-set-1.md)
- [Mock Exam Set 2](mock-questions/mock-exam-set-2.md)

---

## External Links

- [KCSA Certification -- CNCF Training Portal](https://training.linuxfoundation.org/certification/kubernetes-and-cloud-native-security-associate-kcsa/)
- [KCSA Exam Curriculum (GitHub)](https://github.com/cncf/curriculum)
- [Kubernetes Official Documentation](https://kubernetes.io/docs/)
- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [CNCF Cloud Native Security Whitepaper](https://github.com/cncf/tag-security/tree/main/community/resources/security-whitepaper)
- [NIST SP 800-190 -- Application Container Security Guide](https://csrc.nist.gov/publications/detail/sp/800-190/final)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
