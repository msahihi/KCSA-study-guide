# KCSA Exam Cheatsheet

> **Version:** v1.0.0 | **Kubernetes:** v1.30.x | **Exam Format:** 60 questions, 90 minutes, multiple choice

---

## Table of Contents

- [Domain 1 -- Overview of Cloud Native Security (14%)](#domain-1--overview-of-cloud-native-security-14)
- [Domain 2 -- Kubernetes Cluster Component Security (22%)](#domain-2--kubernetes-cluster-component-security-22)
- [Domain 3 -- Kubernetes Security Fundamentals (22%)](#domain-3--kubernetes-security-fundamentals-22)
- [Domain 4 -- Kubernetes Threat Model (16%)](#domain-4--kubernetes-threat-model-16)
- [Domain 5 -- Platform Security (16%)](#domain-5--platform-security-16)
- [Domain 6 -- Compliance and Security Frameworks (10%)](#domain-6--compliance-and-security-frameworks-10)
- [Essential Commands](#essential-commands)
- [Quick Reference Tables](#quick-reference-tables)
- [Common Patterns and Best Practices](#common-patterns-and-best-practices)
- [Exam Tips](#exam-tips)

---

<details>
<summary><strong>Domain 1 -- Overview of Cloud Native Security (14%)</strong></summary>

### The 4Cs of Cloud Native Security

Four nested layers -- each depends on the security of the layer beneath it.

```
Cloud > Cluster > Container > Code
```

| Layer | Key Controls |
|-------|-------------|
| **Cloud** | IAM, VPC, Security Groups, KMS/Encryption, CloudTrail, OS Patching |
| **Cluster** | RBAC, Network Policies, Admission Controllers, etcd Encryption, Audit Logging, Pod Security Standards |
| **Container** | Image Scanning, Minimal Images, Non-root, Read-only FS, SecurityContext, Capabilities, Resource Limits, Image Signing |
| **Code** | TLS, Input Validation, SAST/DAST, Dependency Scanning, Secret Management in Code |

**Critical rule:** You cannot fix an outer-layer weakness by adding inner-layer controls.

### Shared Responsibility Model

- **Cloud provider:** Physical security, hypervisor, managed services
- **Customer:** Cluster configuration, workload security, application code, data protection

### Security Controls Classification

| Type | When | Kubernetes Examples |
|------|------|-------------------|
| **Preventive** | Before incident | RBAC, Network Policies, Admission Controllers, PSS |
| **Detective** | During/after incident | Audit Logging, Falco, Image Scanning, kube-bench |
| **Corrective** | After detection | Rollback, Pod Quarantine, Secret Rotation, Certificate Rotation |

### Isolation Techniques

| Technique | What It Isolates | Key Detail |
|-----------|-----------------|-----------|
| **Namespaces** | Logical (RBAC, quotas, PSS scope) | Does NOT isolate network traffic by default |
| **Network Policies** | Network (pod-to-pod, pod-to-external) | Requires compatible CNI (Calico, Cilium) |
| **seccomp** | System calls | `RuntimeDefault` is recommended baseline |
| **AppArmor** | File/network access + capabilities | v1.30 uses `securityContext.appArmorProfile` field |
| **SELinux** | Label-based mandatory access control | Uses `seLinuxOptions` in securityContext |
| **cgroups** | Resources (CPU, memory, I/O) | Enforced via resource limits |
| **RuntimeClass** | Container runtime selection per pod | gVisor (user-space kernel), Kata (lightweight VM) |

### Image Security

- **Scanning tools:** Trivy (Aqua), Grype (Anchore)
- **Signing:** cosign (Sigstore) -- key-based or keyless (OIDC)
- **Minimal images:** distroless (~2 MB), scratch (0 MB), alpine (~7 MB)
- **SBOMs:** SPDX, CycloneDX formats -- generated with Syft or Trivy
- **Image tags are mutable** -- always use digests (`@sha256:...`) in production

> **Source:** [domains/01-cloud-native-security/](domains/01-cloud-native-security/)

</details>

---

<details>
<summary><strong>Domain 2 -- Kubernetes Cluster Component Security (22%)</strong></summary>

### API Server Security

The API server is the only component that talks directly to etcd. Request flow:

```
Authentication -> Authorization -> Admission Control -> Persist to etcd
```

**Critical API Server Flags:**

| Flag | Recommended Value | Purpose |
|------|------------------|---------|
| `--anonymous-auth` | `false` | Disable anonymous authentication |
| `--authorization-mode` | `Node,RBAC` | Use Node + RBAC authorization |
| `--enable-admission-plugins` | `NodeRestriction,PodSecurity,...` | Enable security admission controllers |
| `--profiling` | `false` | Disable profiling endpoint |
| `--audit-log-path` | `/var/log/audit.log` | Enable audit logging |
| `--tls-min-version` | `VersionTLS12` | Enforce minimum TLS version |
| `--encryption-provider-config` | Path to config | Enable encryption at rest |
| `--service-account-lookup` | `true` | Verify SA tokens exist |

### Kubelet Security

| Setting | Secure Value | Risk if Misconfigured |
|---------|-------------|----------------------|
| `authentication.anonymous.enabled` | `false` | Unauthenticated access to kubelet API |
| `authorization.mode` | `Webhook` | AlwaysAllow lets anyone exec into containers |
| `readOnlyPort` | `0` (disabled) | Port 10255 exposes pod info without auth |
| `rotateCertificates` | `true` | Certificates expire and are not renewed |
| `protectKernelDefaults` | `true` | Kernel parameters can be modified |

**Kubelet ports:** 10250 (HTTPS API), 10255 (read-only HTTP -- disable it)

### etcd Security

- Stores ALL cluster state; secrets are base64-encoded by default (not encrypted)
- Only the API server should communicate with etcd directly
- **Ports:** 2379 (client), 2380 (peer)

**Encryption at rest providers (strongest to weakest):**

| Provider | Key Management | Recommendation |
|----------|---------------|---------------|
| `kms` v2 | External KMS (AWS, GCP, Azure, Vault) | Best for production |
| `aescbc` | Local key in config | Good for most clusters |
| `secretbox` | Local key in config | Good alternative |
| `aesgcm` | Local key in config | Must rotate keys frequently |
| `identity` | None (plaintext) | Never use alone for secrets |

**Require mutual TLS:** `--client-cert-auth=true` and `--peer-client-cert-auth=true`

### Container Runtimes

| Runtime | Isolation Level | Best For |
|---------|----------------|---------|
| **runc** (standard) | Namespace + cgroup, shared kernel | Trusted workloads |
| **gVisor** (runsc) | User-space kernel intercepts syscalls | Multi-tenant, untrusted code |
| **Kata Containers** | Lightweight VM, separate guest kernel | Highest security, compliance |

**RuntimeClass** is the Kubernetes mechanism for selecting runtimes per pod.

### Other Components

- **kube-proxy modes:** iptables (default), IPVS (better performance), nftables
- **CNI security:** Must support Network Policies; Calico, Cilium are common choices
- **Storage security:** Encrypt PVs at rest, use RBAC on PV/PVC, StorageClass encryption

> **Source:** [domains/02-cluster-component-security/](domains/02-cluster-component-security/)

</details>

---

<details>
<summary><strong>Domain 3 -- Kubernetes Security Fundamentals (22%)</strong></summary>

### Pod Security Standards (PSS)

| Control | Privileged | Baseline | Restricted |
|---------|-----------|----------|------------|
| hostNetwork / hostPID / hostIPC | Allowed | **Blocked** | **Blocked** |
| Privileged containers | Allowed | **Blocked** | **Blocked** |
| Capabilities (add) | Any | Limited set | Only `NET_BIND_SERVICE` |
| Capabilities (drop ALL) | Not required | Not required | **Required** |
| hostPath volumes | Allowed | **Blocked** | **Blocked** |
| Volume types | Any | Most types | Restricted set only |
| allowPrivilegeEscalation | Allowed | Allowed | **Must be false** |
| runAsNonRoot | Not required | Not required | **Required** |
| Seccomp profile | Any | Cannot be `Unconfined` | **Must be set** (`RuntimeDefault`/`Localhost`) |

### Pod Security Admission (PSA)

Three modes configured via namespace labels:

| Mode | Label | Behavior |
|------|-------|----------|
| **enforce** | `pod-security.kubernetes.io/enforce` | Rejects non-compliant pods |
| **audit** | `pod-security.kubernetes.io/audit` | Logs violations in audit log |
| **warn** | `pod-security.kubernetes.io/warn` | Shows warnings to user |

**Label format:** `pod-security.kubernetes.io/<MODE>: <LEVEL>`
**Version pin:** `pod-security.kubernetes.io/<MODE>-version: v1.30`

### RBAC (Role-Based Access Control)

**Four resource types:**

| Resource | Scope | Binds With |
|----------|-------|-----------|
| **Role** | Namespace | RoleBinding |
| **ClusterRole** | Cluster-wide | ClusterRoleBinding or RoleBinding |
| **RoleBinding** | Namespace | Binds Role or ClusterRole to subjects in a namespace |
| **ClusterRoleBinding** | Cluster-wide | Binds ClusterRole to subjects across all namespaces |

**RBAC Verbs:** `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, `deletecollection`

**Dangerous verbs:** `escalate`, `bind`, `impersonate` -- allow privilege escalation

**Built-in ClusterRoles:**

| ClusterRole | Access Level |
|------------|-------------|
| `cluster-admin` | Full access to all resources (superuser) |
| `admin` | Full access within a namespace (no quota/namespace modification) |
| `edit` | Read/write most resources in a namespace (no roles/bindings) |
| `view` | Read-only access to most resources (no secrets) |

### Authentication Methods

| Method | Use Case | Notes |
|--------|----------|-------|
| X.509 Client Certificates | Component-to-component | CN=username, O=group; cannot revoke individually |
| OIDC | Human users (production) | Integrates with IdPs (Dex, Keycloak, Azure AD) |
| Service Account Tokens | Pod identity | Bound tokens (v1.30) are time-limited and audience-bound |
| Bootstrap Tokens | Node joining | Used during TLS bootstrapping |

### Secrets

**Types:**

| Type | Required Keys |
|------|--------------|
| `Opaque` | Any key/value (default) |
| `kubernetes.io/tls` | `tls.crt`, `tls.key` |
| `kubernetes.io/dockerconfigjson` | `.dockerconfigjson` |
| `kubernetes.io/basic-auth` | `username`, `password` |
| `kubernetes.io/ssh-auth` | `ssh-privatekey` |
| `kubernetes.io/service-account-token` | Auto-populated (legacy) |

**Key facts:**

- Base64-encoded by default, NOT encrypted
- Enable EncryptionConfiguration for encryption at rest
- Access via: environment variables, volume mounts, or Kubernetes API
- RBAC controls who can read/write secrets

### Network Policy

- **Default behavior:** All pods can communicate with all pods
- **Once any policy selects a pod:** all traffic not explicitly allowed is denied
- **Additive only:** no deny rules; union of all matching policies
- **Requires compatible CNI:** Calico, Cilium, Weave Net (NOT kubenet)
- **Always allow DNS:** egress to port 53 UDP/TCP for DNS resolution

**Selector types in rules:**

| Selector | Scope |
|----------|-------|
| `podSelector` | Pods in same namespace |
| `namespaceSelector` | Pods in matching namespaces |
| `podSelector` + `namespaceSelector` | Pods with label X in namespaces with label Y |
| `ipBlock` | CIDR ranges (with optional `except`) |

### Audit Logging

**Levels (least to most verbose):**

| Level | What is Logged |
|-------|---------------|
| `None` | Nothing |
| `Metadata` | User, timestamp, resource, verb, response code |
| `Request` | Metadata + request body |
| `RequestResponse` | Metadata + request body + response body |

**Stages:** RequestReceived, ResponseStarted (long-running only), ResponseComplete, Panic

> **Source:** [domains/03-kubernetes-security-fundamentals/](domains/03-kubernetes-security-fundamentals/)

</details>

---

<details>
<summary><strong>Domain 4 -- Kubernetes Threat Model (16%)</strong></summary>

### STRIDE Threat Model

| Threat | Description | Kubernetes Example |
|--------|-------------|-------------------|
| **S**poofing | Impersonating another identity | Stolen service account token, forged client certificate |
| **T**ampering | Modifying data or code | Mutating webhook abuse, image tag mutation |
| **R**epudiation | Denying actions taken | Disabled audit logging |
| **I**nformation Disclosure | Exposing sensitive data | Unencrypted etcd, exposed secrets in env vars |
| **D**enial of Service | Disrupting availability | Resource bomb pods, API server flooding |
| **E**levation of Privilege | Gaining unauthorized access | Privileged container escape, RBAC misconfiguration |

### Trust Boundaries

```
Internet -> Ingress/LB -> API Server -> Pod Network -> Container -> Host
```

Key trust boundaries: external-to-cluster, namespace-to-namespace, pod-to-node, container-to-host kernel

### Privilege Escalation Paths

| Vector | How It Works | Defense |
|--------|-------------|---------|
| Privileged containers | Full host access via `privileged: true` | PSS Baseline/Restricted |
| Host namespace access | `hostPID`, `hostNetwork`, `hostIPC` | PSS Baseline/Restricted |
| hostPath mounts | Read/write host filesystem | PSS Baseline/Restricted |
| Writable container socket | Access to container runtime | Read-only FS, drop capabilities |
| RBAC escalate/bind verbs | Create higher-privilege roles | Restrict dangerous verbs |
| Service account token theft | Impersonate pod identity | `automountServiceAccountToken: false` |
| Node compromise | Kubelet access to cluster | NodeRestriction admission controller |

### Container Breakout Vectors

- Kernel exploits from shared kernel (standard runc)
- Privileged mode + device access
- Writable hostPath volumes to node filesystem
- Container runtime CVEs (containerd, runc)

**Mitigation:** Sandboxed runtimes (gVisor, Kata), drop ALL capabilities, seccomp RuntimeDefault

### Persistence Techniques

- Backdoor CronJobs/DaemonSets
- Mutating admission webhooks
- Modified static pod manifests
- Compromised container images in registry
- Rogue service accounts with cluster-admin

### Denial of Service Prevention

| Control | What It Prevents |
|---------|-----------------|
| **ResourceQuota** | Namespace-level resource exhaustion |
| **LimitRange** | Per-container/pod resource defaults and maximums |
| **PID limits** | Fork bombs (`podPidsLimit` in kubelet config) |
| **API Priority and Fairness** | API server request flooding |
| **Network Policies** | Network-based DoS between pods |

### Runtime Security -- Falco

- Monitors syscalls for suspicious container behavior
- Detects: shell spawning in containers, unexpected network connections, file access to sensitive paths
- Uses rules with conditions, output templates, and priority levels
- eBPF-based alternatives: Tracee, Tetragon (Cilium)

> **Source:** [domains/04-kubernetes-threat-model/](domains/04-kubernetes-threat-model/)

</details>

---

<details>
<summary><strong>Domain 5 -- Platform Security (16%)</strong></summary>

### Supply Chain Security

**SLSA Framework (Supply-chain Levels for Software Artifacts):**

| Level | Key Requirement |
|-------|----------------|
| SLSA 1 | Build provenance exists (documentation of build process) |
| SLSA 2 | Hosted build platform, authenticated provenance |
| SLSA 3 | Hardened builds, non-falsifiable provenance |
| SLSA 4 | Two-person review, hermetic and reproducible builds |

**Key concepts:** Provenance (build origin metadata), Attestation (signed statements about artifacts), SBOMs

**cosign (Sigstore):**

- Key-based: `cosign sign --key cosign.key <image>`
- Keyless: `cosign sign <image>` (uses OIDC identity from CI)
- Verify: `cosign verify --key cosign.pub <image>`

### Admission Controllers

**Built-in security-critical controllers:**

| Controller | Type | Purpose |
|-----------|------|---------|
| **NodeRestriction** | Validating | Limits kubelet to its own Node/Pod objects |
| **PodSecurity** | Validating | Enforces Pod Security Standards per namespace |
| **LimitRanger** | Mutating + Validating | Enforces resource limits per namespace |
| **ResourceQuota** | Validating | Enforces resource quotas per namespace |
| **ServiceAccount** | Mutating | Automounts SA tokens into pods |
| **AlwaysPullImages** | Mutating | Forces image pull on every pod start |
| **ImagePolicyWebhook** | Validating | External image policy decisions |

**External policy engines:**

| Engine | Policy Language | Key Feature |
|--------|----------------|------------|
| **OPA Gatekeeper** | Rego | ConstraintTemplates + Constraints |
| **Kyverno** | YAML (native K8s) | ClusterPolicy resources, generate/mutate/validate |

**Admission webhook order:** Mutating webhooks run first, then Validating webhooks

### Service Mesh Security

| Feature | How It Helps |
|---------|-------------|
| **mTLS** | Encrypts and authenticates all service-to-service traffic |
| **AuthorizationPolicy** (Istio) | Fine-grained L7 access control between services |
| **PeerAuthentication** | Enforces mTLS mode (STRICT, PERMISSIVE, DISABLE) |
| **Certificate rotation** | Automatic short-lived certificate renewal (~24h) |

**Istio mTLS modes:**

- `STRICT` -- Only mTLS (reject plaintext)
- `PERMISSIVE` -- Accept both mTLS and plaintext (for migration)
- `DISABLE` -- No mTLS

### PKI and Certificate Management

- **cert-manager:** Automates certificate lifecycle in Kubernetes (ACME, self-signed, CA)
- **CertificateSigningRequest (CSR):** Built-in K8s API for certificate requests
- Kubelet TLS bootstrapping: auto-obtains certificates when joining cluster
- Enable `rotateCertificates: true` for automatic renewal

### Ingress Security

- Terminate TLS at ingress controller
- Use HTTPS backends where possible
- Rate limiting, WAF integration
- Restrict ingress class and annotations

### Image Registry Security

- Enforce trusted registries via admission controllers
- Require image digests (not mutable tags)
- Enable vulnerability scanning on push
- Use `imagePullSecrets` for private registries

> **Source:** [domains/05-platform-security/](domains/05-platform-security/)

</details>

---

<details>
<summary><strong>Domain 6 -- Compliance and Security Frameworks (10%)</strong></summary>

### CIS Kubernetes Benchmark

- Published by Center for Internet Security
- **kube-bench** automates CIS checks
- **Level 1 (L1):** Essential settings, minimal performance impact
- **Level 2 (L2):** Enhanced settings, may reduce functionality

**Benchmark sections:**

| Section | Area |
|---------|------|
| 1 | Control Plane Components (API server, controller manager, scheduler) |
| 2 | etcd (TLS, file permissions) |
| 3 | Control Plane Configuration (authentication, authorization, admission) |
| 4 | Worker Nodes (kubelet config, file permissions) |
| 5 | Policies (RBAC, PSS, Network Policies, Secrets) |

### NIST Frameworks

**NIST Cybersecurity Framework (CSF) -- 5 functions:**

| Function | Kubernetes Mapping |
|----------|-------------------|
| **Identify** | Cluster/namespace inventory, SBOM generation, data flow documentation |
| **Protect** | RBAC, Network Policies, PSS, encryption, admission controllers |
| **Detect** | Audit logging, Falco, image scanning, kube-bench |
| **Respond** | Incident runbooks, automated rollback, pod quarantine |
| **Recover** | etcd backup/restore, GitOps redeployment, post-incident review |

**NIST SP 800-190:** Application Container Security Guide -- covers image, registry, orchestrator, container, and host OS risks.

### MITRE ATT&CK for Containers

Microsoft Threat Matrix for Kubernetes maps tactics and techniques:

- Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion
- Credential Access, Discovery, Lateral Movement, Collection, Impact

### SLSA Levels (Supply Chain)

| Level | Assurance |
|-------|----------|
| SLSA 1 | Provenance exists |
| SLSA 2 | Hosted build, authenticated provenance |
| SLSA 3 | Hardened builds, non-falsifiable provenance |
| SLSA 4 | Two-person review, hermetic builds |

### Compliance as Code

- **kube-bench:** CIS Benchmark automation
- **kubescape:** Multi-framework scanning (NSA-CISA, MITRE, CIS)
- **OPA/Gatekeeper:** Policy-as-code enforcement
- **Kyverno:** Kubernetes-native policy engine

### Compliance Standards Mapping

| Requirement | SOC 2 | ISO 27001 | PCI DSS | K8s Control |
|-------------|:-----:|:---------:|:-------:|------------|
| Access control | Yes | Yes | Yes | RBAC, Service Accounts |
| Audit logging | Yes | Yes | Yes | API audit logging |
| Encryption at rest | Yes | Yes | Yes | etcd encryption, KMS |
| Encryption in transit | Yes | Yes | Yes | TLS, mTLS, service mesh |
| Network segmentation | -- | Yes | Yes | Network Policies |
| Vulnerability management | Yes | Yes | Yes | Image scanning |
| Incident response | Yes | Yes | Yes | Alerting, runbooks, rollback |

> **Source:** [domains/06-compliance-and-security-frameworks/](domains/06-compliance-and-security-frameworks/)

</details>

---

## Essential Commands

### kubectl Security Commands

```bash
# Check if you can perform an action
kubectl auth can-i create pods --namespace production
kubectl auth can-i '*' '*' --all-namespaces          # am I cluster-admin?
kubectl auth can-i get secrets --as system:serviceaccount:default:mysa

# Create RBAC resources
kubectl create role pod-reader --verb=get,list,watch --resource=pods -n production
kubectl create clusterrole secret-reader --verb=get,list --resource=secrets
kubectl create rolebinding read-pods --role=pod-reader --user=jane -n production
kubectl create clusterrolebinding read-secrets --clusterrole=secret-reader --group=auditors

# Create secrets
kubectl create secret generic db-creds --from-literal=user=admin --from-literal=pass=secret -n production
kubectl create secret tls my-tls --cert=server.crt --key=server.key
kubectl create secret docker-registry regcred --docker-server=reg.io --docker-username=user --docker-password=pass

# Label namespace for Pod Security Admission
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.30 \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted

# Dry-run PSA to check violations
kubectl label --dry-run=server --overwrite ns my-namespace \
  pod-security.kubernetes.io/enforce=restricted

# Inspect security context of running pods
kubectl get pod <name> -o jsonpath='{.spec.securityContext}'
kubectl get pod <name> -o jsonpath='{.spec.containers[*].securityContext}'

# Check service accounts
kubectl get serviceaccount -n production
kubectl get rolebinding,clusterrolebinding --all-namespaces -o wide | grep <sa-name>
```

### Trivy Commands

```bash
# Scan image for vulnerabilities
trivy image nginx:1.25
trivy image --severity HIGH,CRITICAL myapp:v1.0

# Fail CI if critical CVEs found
trivy image --exit-code 1 --severity CRITICAL myapp:v1.0

# Scan for vulns, secrets, and misconfigurations
trivy image --scanners vuln,secret,misconfig myapp:v1.0

# Generate SBOM
trivy image --format spdx-json --output sbom.json myapp:v1.0

# Scan an SBOM
trivy sbom sbom.spdx.json
```

### cosign Commands

```bash
# Generate key pair
cosign generate-key-pair

# Sign an image (key-based)
cosign sign --key cosign.key registry.example.com/myapp:v1.0

# Verify an image
cosign verify --key cosign.pub registry.example.com/myapp:v1.0

# Keyless signing (CI/CD with OIDC)
cosign sign registry.example.com/myapp:v1.0

# Attach SBOM to image
cosign attach sbom --sbom sbom.spdx.json registry.example.com/myapp:v1.0
```

### kube-bench Commands

```bash
# Run all CIS checks
kube-bench run

# Run specific component checks
kube-bench run --targets master
kube-bench run --targets node
kube-bench run --targets etcd
kube-bench run --targets policies

# JSON output for automation
kube-bench run --json > cis-results.json
```

---

## Quick Reference Tables

### Pod Security Standards Comparison

| Control | Privileged | Baseline | Restricted |
|---------|:---------:|:--------:|:----------:|
| hostNetwork | Yes | No | No |
| hostPID | Yes | No | No |
| hostIPC | Yes | No | No |
| privileged | Yes | No | No |
| hostPath volumes | Yes | No | No |
| hostPort | Yes | No | No |
| capabilities.add (any) | Yes | Limited | Only `NET_BIND_SERVICE` |
| capabilities.drop ALL | -- | -- | Required |
| allowPrivilegeEscalation=false | -- | -- | Required |
| runAsNonRoot=true | -- | -- | Required |
| seccomp profile set | -- | Not `Unconfined` | Required (`RuntimeDefault`/`Localhost`) |
| Volume types | Any | Most | 8 safe types only |

### RBAC Verbs

| Verb | Description |
|------|-------------|
| `get` | Read a single resource |
| `list` | List resources |
| `watch` | Watch for changes |
| `create` | Create a resource |
| `update` | Update an existing resource |
| `patch` | Partially update a resource |
| `delete` | Delete a single resource |
| `deletecollection` | Delete multiple resources |
| `escalate` | (Dangerous) Create roles with more permissions than you have |
| `bind` | (Dangerous) Bind roles with more permissions than you have |
| `impersonate` | (Dangerous) Act as another user/group/SA |

### Built-in ClusterRoles

| ClusterRole | Secrets | Roles/Bindings | Most Resources | Namespace Admin |
|------------|:-------:|:--------------:|:-------------:|:---------------:|
| `cluster-admin` | Full | Full | Full | Full (all namespaces) |
| `admin` | Full | Full | Full | Yes (single namespace) |
| `edit` | Full | No | Read/Write | No |
| `view` | No | No | Read-only | No |

### Admission Controllers Reference

| Controller | Type | Default Enabled | Purpose |
|-----------|------|:--------------:|---------|
| NodeRestriction | V | Yes | Limits kubelet modifications |
| PodSecurity | V | Yes | Enforces PSS per namespace |
| LimitRanger | M+V | Yes | Per-container resource defaults/limits |
| ResourceQuota | V | Yes | Namespace resource quotas |
| ServiceAccount | M | Yes | Automounts SA tokens |
| MutatingAdmissionWebhook | M | Yes | External mutating webhooks |
| ValidatingAdmissionWebhook | V | Yes | External validating webhooks |
| AlwaysPullImages | M | No | Forces image pull every time |
| ImagePolicyWebhook | V | No | External image policy |
| ValidatingAdmissionPolicy | V | Yes | In-tree CEL-based validation |

*(M = Mutating, V = Validating)*

### Network Policy Selectors

| Selector | In `podSelector` (spec) | In `ingress.from` / `egress.to` |
|----------|------------------------|--------------------------------|
| `podSelector` | Selects which pods policy applies to | Matches source/destination pods in **same namespace** |
| `namespaceSelector` | N/A | Matches pods in **namespaces** with given labels |
| Both combined | N/A | Pods with label X **in** namespaces with label Y |
| `ipBlock` | N/A | CIDR range (with optional `except`) |
| `{}` (empty) | All pods in namespace | All pods (in context) |

### Secret Types

| Type | Usage | Created With |
|------|-------|-------------|
| `Opaque` | Generic key-value pairs | `kubectl create secret generic` |
| `kubernetes.io/tls` | TLS certs | `kubectl create secret tls` |
| `kubernetes.io/dockerconfigjson` | Registry auth | `kubectl create secret docker-registry` |
| `kubernetes.io/basic-auth` | Username/password | Manual YAML |
| `kubernetes.io/ssh-auth` | SSH keys | Manual YAML |
| `kubernetes.io/service-account-token` | SA tokens (legacy) | Auto-created |

### Audit Log Levels

| Level | Metadata | Request Body | Response Body |
|-------|:--------:|:------------:|:-------------:|
| None | -- | -- | -- |
| Metadata | Yes | -- | -- |
| Request | Yes | Yes | -- |
| RequestResponse | Yes | Yes | Yes |

---

## Common Patterns and Best Practices

### Hardened Pod Security Context

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hardened-pod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10000
    runAsGroup: 10000
    fsGroup: 10000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: registry.example.com/myapp:v1.0@sha256:abc123...
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: 100m
        memory: 128Mi
      limits:
        cpu: 500m
        memory: 256Mi
    volumeMounts:
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: tmp
    emptyDir: {}
```

### Default Deny Network Policy

```yaml
# Deny ALL ingress and egress in a namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
---
# Then allow DNS egress (required for service discovery)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to: []
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
```

### RBAC Least-Privilege Role

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-developer
  namespace: production
rules:
- apiGroups: ["", "apps"]
  resources: ["pods", "deployments", "services", "configmaps"]
  verbs: ["get", "list", "watch", "create", "update"]
- apiGroups: [""]
  resources: ["pods/log"]
  verbs: ["get"]
# No access to secrets, roles, bindings, or cluster-scoped resources
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-developer-binding
  namespace: production
subjects:
- kind: Group
  name: dev-team
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: app-developer
  apiGroup: rbac.authorization.k8s.io
```

### Namespace Isolation Template

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: team-alpha
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: v1
kind: ResourceQuota
metadata:
  name: team-alpha-quota
  namespace: team-alpha
spec:
  hard:
    requests.cpu: "4"
    requests.memory: 8Gi
    limits.cpu: "8"
    limits.memory: 16Gi
    pods: "20"
    secrets: "20"
---
apiVersion: v1
kind: LimitRange
metadata:
  name: team-alpha-limits
  namespace: team-alpha
spec:
  limits:
  - type: Container
    default:
      cpu: 500m
      memory: 256Mi
    defaultRequest:
      cpu: 100m
      memory: 128Mi
    max:
      cpu: "2"
      memory: 2Gi
```

---

## Exam Tips

### General Strategy

- **Read every word** -- exam questions often hinge on a single word like "default," "always," or "only"
- **Eliminate wrong answers first** -- remove obviously incorrect options to improve your odds
- **Flag and return** -- do not spend more than 90 seconds on a single question; flag it and move on
- **Look for "best" answers** -- multiple options may be partially correct; choose the most complete or most accurate one
- **Watch for negative questions** -- "which of the following is NOT..." requires careful reading

### Focus Areas by Domain Weight

| Priority | Domain | Weight | Study Focus |
|----------|--------|:------:|------------|
| 1 | D2: Cluster Component Security | 22% | API server flags, kubelet hardening, etcd encryption |
| 1 | D3: Security Fundamentals | 22% | PSS/PSA, RBAC, Network Policies, Secrets, Audit Logging |
| 2 | D4: Threat Model | 16% | STRIDE, privilege escalation, container breakout |
| 2 | D5: Platform Security | 16% | Supply chain (SLSA, cosign), admission controllers, service mesh |
| 3 | D1: Cloud Native Security | 14% | 4Cs model, isolation techniques, image security |
| 3 | D6: Compliance Frameworks | 10% | CIS Benchmarks, NIST CSF, kube-bench |

### Common Exam Traps

1. **Namespaces do NOT provide network isolation by default** -- you need Network Policies
2. **base64 encoding is NOT encryption** -- secrets in etcd are encoded, not encrypted by default
3. **Image tags are mutable** -- digests (`@sha256:`) are immutable; use digests in production
4. **PodSecurityPolicy is removed (v1.25)** -- the replacement is PSS + PSA
5. **Network Policies require a compatible CNI** -- kubenet does NOT enforce them
6. **RBAC is default-deny** -- if no role grants access, it is denied
7. **Mutating webhooks run before validating webhooks** -- order matters
8. **The API server is the only component that talks to etcd** -- nothing else should
9. **`AlwaysAllow` kubelet authorization is insecure** -- use `Webhook` mode
10. **cosign keyless signing uses OIDC** -- no private key needed when using CI identity

### Last-Minute Checklist

- [ ] Can you name the 4Cs in order and classify controls into each layer?
- [ ] Can you list the three PSS levels and what each one blocks?
- [ ] Can you explain the three PSA modes and how namespace labels work?
- [ ] Do you know the critical API server flags and their secure values?
- [ ] Can you describe the difference between Role/ClusterRole and RoleBinding/ClusterRoleBinding?
- [ ] Do you understand default-deny Network Policy and when DNS egress is needed?
- [ ] Can you explain etcd encryption at rest and the provider hierarchy?
- [ ] Do you know STRIDE and can you give a K8s example for each letter?
- [ ] Can you describe the SLSA levels and what cosign does?
- [ ] Do you know what kube-bench checks and what CIS Benchmark levels mean?
- [ ] Can you identify privilege escalation vectors (privileged containers, hostPath, host namespaces)?
- [ ] Do you understand the difference between Trivy (scanning) and cosign (signing)?
