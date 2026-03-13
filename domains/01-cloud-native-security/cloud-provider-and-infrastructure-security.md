# Cloud Provider and Infrastructure Security

## Overview

Cloud Provider and Infrastructure Security represents the outermost layer of the 4Cs model (the **Cloud** layer). It encompasses the security controls provided by cloud providers (AWS, GCP, Azure), the shared responsibility model that defines who secures what, and the hardening of infrastructure components such as nodes, operating systems, and network foundations. For the KCSA exam, you must understand how infrastructure security underpins all other layers and where the boundary between provider and customer responsibility lies.

This topic is critical because **a misconfigured cloud infrastructure undermines every other security layer.** Kubernetes running on insecure infrastructure cannot be considered secure regardless of how well the cluster, containers, or code are configured.

## Key Topics

### The Shared Responsibility Model

The **shared responsibility model** defines the boundary between what the cloud provider secures and what the customer must secure. This boundary shifts depending on the service model used.

```
+=============================================================+
|                  SHARED RESPONSIBILITY MODEL                 |
+=============================================================+
|                                                              |
|  CLOUD PROVIDER Responsibility:                              |
|  +--------------------------------------------------------+  |
|  | Physical security, hardware, hypervisor, global        |  |
|  | network infrastructure, regional availability          |  |
|  +--------------------------------------------------------+  |
|                                                              |
|  SHARED Responsibility:                                      |
|  +--------------------------------------------------------+  |
|  | OS patching (managed services vs self-managed),        |  |
|  | network configuration, encryption configuration        |  |
|  +--------------------------------------------------------+  |
|                                                              |
|  CUSTOMER Responsibility:                                    |
|  +--------------------------------------------------------+  |
|  | Data classification, IAM configuration, application    |  |
|  | security, network policies, encryption key management, |  |
|  | Kubernetes configuration, container security           |  |
|  +--------------------------------------------------------+  |
|                                                              |
+=============================================================+
```

**How it applies to managed Kubernetes services:**

| Responsibility | Managed K8s (EKS/GKE/AKS) | Self-Managed K8s |
|----------------|----------------------------|-------------------|
| Control plane | Cloud provider | Customer |
| Worker node OS | Customer (or managed node groups) | Customer |
| Kubernetes upgrades | Shared | Customer |
| Network configuration | Customer | Customer |
| IAM / RBAC | Customer | Customer |
| Pod security | Customer | Customer |
| Application security | Customer | Customer |
| Physical infrastructure | Cloud provider | Customer (on-prem) |

> **Exam tip:** In managed Kubernetes (EKS, GKE, AKS), the cloud provider manages the control plane, but the customer is still responsible for worker node security, network policies, RBAC, and workload configuration.

---

### Cloud Provider Security Features

#### Identity and Access Management (IAM)

**IAM** controls who can access cloud resources and what actions they can perform. It is the first line of defense at the Cloud layer.

**Key IAM principles:**

- **Principle of least privilege** -- grant only the minimum permissions needed
- **Role-based access** -- assign permissions through roles, not directly to users
- **Multi-factor authentication (MFA)** -- require MFA for all human users
- **Service accounts** -- use dedicated service accounts for applications with scoped permissions
- **Temporary credentials** -- prefer short-lived tokens over long-lived API keys

**Example -- GCP IAM binding for a GKE service account (least privilege):**

```bash
# Create a GCP service account for a specific workload
gcloud iam service-accounts create my-app-sa \
  --display-name="My Application Service Account"

# Grant only the permissions the workload needs
gcloud projects add-iam-policy-binding my-project \
  --member="serviceAccount:my-app-sa@my-project.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer"

# Bind the GCP service account to a Kubernetes service account
gcloud iam service-accounts add-iam-policy-binding \
  my-app-sa@my-project.iam.gserviceaccount.com \
  --role="roles/iam.workloadIdentityUser" \
  --member="serviceAccount:my-project.svc.id.goog[my-namespace/my-k8s-sa]"
```

#### Virtual Private Cloud (VPC) and Network Security

**VPC** provides network isolation for cloud resources. Kubernetes clusters should be deployed within properly configured VPCs.

**Key network security controls:**

- **Private clusters** -- API server accessible only from internal networks
- **Subnets** -- separate public and private subnets for different workload tiers
- **Security groups / Firewall rules** -- restrict traffic to only what is necessary
- **Private endpoints** -- access cloud services without traversing the public internet
- **Network segmentation** -- isolate production, staging, and development environments

**Example -- AWS VPC configuration for EKS (Terraform):**

```hcl
resource "aws_vpc" "eks_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "eks-production-vpc"
  }
}

resource "aws_subnet" "private" {
  count             = 3
  vpc_id            = aws_vpc.eks_vpc.id
  cidr_block        = cidrsubnet(aws_vpc.eks_vpc.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.available.names[count.index]

  tags = {
    "kubernetes.io/role/internal-elb" = "1"
  }
}
```

#### Encryption Services

Cloud providers offer encryption services for data protection:

- **Encryption at rest** -- KMS (Key Management Service) for encrypting etcd, persistent volumes, and storage
- **Encryption in transit** -- TLS certificates, load balancer termination
- **Key rotation** -- automatic rotation of encryption keys
- **Customer-managed keys (CMK)** -- keys managed by the customer for additional control

**Example -- AWS KMS envelope encryption for EKS secrets:**

```yaml
apiVersion: v1
kind: EncryptionConfiguration
resources:
- resources:
  - secrets
  providers:
  - kms:
      name: aws-kms
      endpoint: unix:///var/run/kmsplugin/socket.sock
      cachesize: 1000
      timeout: 3s
  - identity: {}
```

---

### Infrastructure and Node Hardening

#### Node Security

Worker nodes are the physical or virtual machines where your Kubernetes pods run. Securing them is essential.

**Node hardening checklist:**

- **Minimize the OS** -- use minimal, purpose-built OS images (e.g., Bottlerocket, Flatcar, Talos)
- **Disable unnecessary services** -- remove or disable services not required for Kubernetes
- **Apply security patches** -- keep the OS and kernel up to date
- **Restrict SSH access** -- disable SSH or limit to bastion hosts only
- **Use immutable infrastructure** -- replace nodes rather than patching in place
- **Enable audit logging** -- log all access and changes to nodes
- **Restrict kubelet access** -- bind kubelet to localhost, require authentication

**Example -- Restricting kubelet configuration:**

```yaml
# /var/lib/kubelet/config.yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
authorization:
  mode: Webhook
readOnlyPort: 0
protectKernelDefaults: true
eventRecordQPS: 0
```

#### OS Hardening

Operating system hardening reduces the attack surface of worker nodes:

- **Remove unnecessary packages** -- only install what Kubernetes requires
- **Configure firewall rules** -- use iptables or nftables to restrict traffic
- **Disable root login** -- prevent direct root access
- **File system permissions** -- restrict access to sensitive files (`/etc/kubernetes/`, `/var/lib/kubelet/`)
- **Enable SELinux or AppArmor** -- enforce mandatory access control
- **Configure sysctl parameters** -- harden kernel parameters

**Example -- Key sysctl settings for Kubernetes nodes:**

```bash
# Restrict core dumps
echo 'fs.suid_dumpable = 0' >> /etc/sysctl.d/99-kubernetes-hardening.conf

# Enable IP spoofing protection
echo 'net.ipv4.conf.all.rp_filter = 1' >> /etc/sysctl.d/99-kubernetes-hardening.conf

# Disable IP source routing
echo 'net.ipv4.conf.all.accept_source_route = 0' >> /etc/sysctl.d/99-kubernetes-hardening.conf

# Enable TCP SYN cookies (protect against SYN flood attacks)
echo 'net.ipv4.tcp_syncookies = 1' >> /etc/sysctl.d/99-kubernetes-hardening.conf

# Apply settings
sysctl --system
```

---

### CIS Benchmarks for Kubernetes Nodes

The **Center for Internet Security (CIS)** publishes benchmarks for securing Kubernetes and the underlying infrastructure. The CIS Kubernetes Benchmark covers both the cluster components and the nodes.

**Key CIS benchmark areas for nodes:**

| Section | Focus |
|---------|-------|
| Worker Node Configuration | kubelet authentication, authorization, and TLS |
| File Permissions | Permissions on kubelet config, certificates, and kubeconfig files |
| Logging | Ensuring audit logging is enabled |
| Network | Firewall rules, port restrictions |

**Running the CIS benchmark with kube-bench:**

```bash
# Run kube-bench against worker nodes
kube-bench run --targets node

# Run the full benchmark
kube-bench run --targets master,node,etcd,policies

# Example output:
# [PASS] 4.1.1 Ensure that the kubelet service file permissions are set to 600 or more restrictive
# [PASS] 4.1.2 Ensure that the kubelet service file ownership is set to root:root
# [FAIL] 4.1.3 If proxy kubeconfig file exists ensure permissions are set to 600 or more restrictive
# [PASS] 4.1.4 If proxy kubeconfig file exists ensure ownership is set to root:root
```

**Example -- Verifying CIS compliance for file permissions:**

```bash
# Check kubelet configuration file permissions (CIS 4.1.1)
stat -c %a /etc/systemd/system/kubelet.service.d/10-kubeadm.conf
# Expected: 644 or more restrictive

# Check kubelet kubeconfig permissions (CIS 4.1.5)
stat -c %a /etc/kubernetes/kubelet.conf
# Expected: 600

# Check certificate authority permissions (CIS 4.1.7)
stat -c %a /etc/kubernetes/pki/ca.crt
# Expected: 644 or more restrictive
```

---

### Network Infrastructure Security

Beyond VPC and security groups, network infrastructure security includes:

- **Load balancer security** -- TLS termination, WAF integration, DDoS protection
- **DNS security** -- DNSSEC, private DNS zones
- **Ingress/egress controls** -- controlling what traffic enters and leaves the cluster
- **Private API server endpoints** -- making the Kubernetes API server accessible only internally
- **Bastion hosts / VPN** -- secure access to cluster management interfaces

**Example -- Configuring a private GKE cluster:**

```bash
# Create a private GKE cluster with no public endpoint
gcloud container clusters create my-cluster \
  --enable-private-nodes \
  --enable-private-endpoint \
  --master-ipv4-cidr=172.16.0.0/28 \
  --network=my-vpc \
  --subnetwork=my-subnet \
  --enable-master-authorized-networks \
  --master-authorized-networks=10.0.0.0/8
```

**Example -- AWS security group for EKS worker nodes:**

```hcl
resource "aws_security_group" "worker_nodes" {
  name_prefix = "eks-worker-"
  vpc_id      = aws_vpc.eks_vpc.id

  # Allow worker-to-worker communication
  ingress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    self      = true
  }

  # Allow kubelet API from control plane
  ingress {
    from_port       = 10250
    to_port         = 10250
    protocol        = "tcp"
    security_groups = [aws_security_group.control_plane.id]
  }

  # Allow outbound internet access for pulling images
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

---

## Practice Example

**Scenario:** You are tasked with securing the infrastructure for a new Kubernetes cluster on AWS that will host a healthcare application subject to HIPAA compliance requirements.

**Step 1 -- VPC Design:**

```
+--------------------------------------------------+
|  VPC: 10.0.0.0/16                                |
|                                                    |
|  +------------------+  +---------------------+    |
|  | Private Subnet   |  | Private Subnet      |    |
|  | 10.0.1.0/24      |  | 10.0.2.0/24         |    |
|  | (Worker Nodes)   |  | (Worker Nodes)      |    |
|  | AZ-1             |  | AZ-2                |    |
|  +------------------+  +---------------------+    |
|                                                    |
|  +------------------+                              |
|  | Private Subnet   |     No public subnets --     |
|  | 10.0.3.0/24      |     all traffic through      |
|  | (RDS Database)   |     VPN/PrivateLink          |
|  +------------------+                              |
+--------------------------------------------------+
```

**Step 2 -- Node hardening configuration:**

```yaml
# kubelet-config.yaml for hardened nodes
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
    cacheTTL: "2m0s"
  x509:
    clientCAFile: "/etc/kubernetes/pki/ca.crt"
authorization:
  mode: Webhook
readOnlyPort: 0
protectKernelDefaults: true
streamingConnectionIdleTimeout: "5m"
tlsCipherSuites:
- TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
- TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
- TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
- TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
```

**Step 3 -- Run CIS benchmark validation:**

```bash
# Deploy kube-bench as a Job
kubectl apply -f - <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: kube-bench-node
spec:
  template:
    spec:
      hostPID: true
      containers:
      - name: kube-bench
        image: docker.io/aquasec/kube-bench:v0.7.0
        command: ["kube-bench", "run", "--targets", "node"]
        volumeMounts:
        - name: var-lib-kubelet
          mountPath: /var/lib/kubelet
          readOnly: true
        - name: etc-kubernetes
          mountPath: /etc/kubernetes
          readOnly: true
      restartPolicy: Never
      volumes:
      - name: var-lib-kubelet
        hostPath:
          path: /var/lib/kubelet
      - name: etc-kubernetes
        hostPath:
          path: /etc/kubernetes
  backoffLimit: 0
EOF
```

---

## Key Points to Remember

1. **The shared responsibility model is fundamental.** In managed Kubernetes (EKS, GKE, AKS), the cloud provider secures the control plane, but the customer is responsible for node security, network configuration, IAM, and workload security.

2. **IAM is the most critical cloud-layer control.** Apply the principle of least privilege, use role-based access, enforce MFA, and prefer temporary credentials over long-lived keys.

3. **Private clusters are a best practice.** The Kubernetes API server should not be exposed to the public internet. Use private endpoints, authorized networks, and VPN/bastion access.

4. **CIS Benchmarks provide concrete hardening guidance.** Use **kube-bench** to validate compliance with the CIS Kubernetes Benchmark on both master and worker nodes.

5. **Node hardening is a customer responsibility** even in managed Kubernetes. Disable anonymous kubelet access, use minimal OS images, restrict SSH, and apply kernel hardening.

6. **Encryption must cover both at rest and in transit.** Use cloud KMS for encrypting etcd secrets and persistent volumes. Enforce TLS for all API communication.

7. **Network segmentation at the infrastructure level** (VPC, subnets, security groups) provides the foundation for all higher-level network security including Kubernetes Network Policies.

---

## Study Resources

- [Kubernetes Documentation: Securing a Cluster](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [kube-bench - CIS Benchmark Tool](https://github.com/aquasecurity/kube-bench)
- [AWS EKS Best Practices Guide - Security](https://aws.github.io/aws-eks-best-practices/security/docs/)
- [GKE Security Overview](https://cloud.google.com/kubernetes-engine/docs/concepts/security-overview)
- [Azure AKS Security Concepts](https://learn.microsoft.com/en-us/azure/aks/concepts-security)
- [Kubernetes Documentation: kubelet Authentication/Authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/)

---

## Hands-On Practice

- [Lab: Namespace Isolation](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Practice infrastructure-level isolation with namespace-based segmentation
- [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Implement network segmentation that complements VPC-level controls
- [Lab: Runtime Security](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Apply node-level security controls to pod workloads
