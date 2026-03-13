# KCSA Hands-On Labs

Practical, hands-on labs aligned with the six domains of the Kubernetes and Cloud Security Associate (KCSA) exam. Each lab reinforces the concepts covered in the corresponding study guide domain.

## How to Use These Labs

1. **Read the domain material first** -- complete the study guide content in [domains/](../domains/) before attempting the matching lab.
2. **Set up your environment** -- see the Environment Setup section below.
3. **Work through the exercises** -- each lab contains step-by-step instructions with explanations.
4. **Verify your work** -- many labs include validation commands or expected output to confirm you completed the exercise correctly.
5. **Experiment** -- modify configurations and observe what changes. Breaking things in a lab is one of the best ways to learn.

## Environment Setup

To run these labs you will need:

- **kubectl** (v1.28+) -- Kubernetes command-line tool
- **A Kubernetes cluster** -- any of the following will work:
  - [kind](https://kind.sigs.k8s.io/) (recommended for local development)
  - [minikube](https://minikube.sigs.k8s.io/)
  - A managed cluster (GKE, EKS, AKS)
- **Helm** (v3+) -- for labs that deploy charts
- **Docker** or a compatible container runtime
- **A terminal** with `bash` or `zsh`

Quick start with kind:

```bash
# Install kind (macOS example)
brew install kind

# Create a cluster
kind create cluster --name kcsa-labs

# Verify connectivity
kubectl cluster-info
```

## Lab Domains

### 1. Cloud Native Security (14%)

[labs/01-cloud-native-security](./01-cloud-native-security/)

Container image scanning, supply chain security, runtime sandboxing, and cloud-native security principles.

### 2. Cluster Component Security (22%)

[labs/02-cluster-component-security](./02-cluster-component-security/)

Securing the API server, etcd, kubelet, kube-proxy, and CoreDNS. TLS bootstrapping and certificate management.

### 3. Kubernetes Security Fundamentals (22%)

[labs/03-kubernetes-security-fundamentals](./03-kubernetes-security-fundamentals/)

Pod Security Standards, RBAC policies, NetworkPolicies, Secrets management, and ServiceAccount hardening.

### 4. Kubernetes Threat Model (16%)

[labs/04-kubernetes-threat-model](./04-kubernetes-threat-model/)

STRIDE-based threat modeling for Kubernetes, attack surface analysis, and common attack scenarios.

### 5. Platform Security (16%)

[labs/05-platform-security](./05-platform-security/)

Node hardening, OS-level controls (AppArmor, seccomp), image signing and verification, and admission controllers.

### 6. Compliance and Security Frameworks (10%)

[labs/06-compliance-and-security-frameworks](./06-compliance-and-security-frameworks/)

CIS Benchmarks, NIST frameworks, audit logging, and compliance-as-code with Open Policy Agent / Gatekeeper.

## Tips

- Labs are designed to be completed independently, but following the domain order is recommended for the best learning path.
- Clean up resources after each lab to avoid conflicts: `kind delete cluster --name kcsa-labs`.
- If a lab requires elevated privileges, it will state so explicitly at the top.
