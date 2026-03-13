# Automation and Tooling

## Overview

Security automation in Kubernetes replaces manual, error-prone security processes with programmatic enforcement, continuous scanning, and automated remediation. This topic covers the tools and practices that make security scalable: CI/CD pipeline security gates, infrastructure as code scanning, GitOps-based auditable deployments, policy as code engines, runtime detection, and automated incident response. The KCSA exam expects you to understand the role of each tool category and how they integrate into a comprehensive Kubernetes security posture.

## Key Topics

### Security Automation in Kubernetes

Security automation spans the entire lifecycle of a Kubernetes workload:

- **Build time** (shift-left): Image vulnerability scanning, SBOM generation, dependency analysis, Dockerfile linting
- **Deploy time** (admission control): Policy enforcement, image signature verification, configuration validation
- **Runtime** (continuous): Behavioral monitoring, anomaly detection, compliance drift detection, log analysis
- **Response** (remediation): Automated isolation of compromised pods, automated rollback, alert-driven workflows

**Why automation matters:**

- Manual security does not scale with Kubernetes' dynamic, declarative nature
- Pods are ephemeral -- runtime threats must be detected and responded to in seconds, not hours
- Compliance requires continuous evidence, not point-in-time audits
- Developer velocity must not be impacted -- automation integrates security into existing workflows

### CI/CD Pipeline Security

A secure CI/CD pipeline embeds security checks at every stage:

**Source Stage:**

- **Secret scanning**: Detect accidentally committed credentials (e.g., `git-secrets`, `trufflehog`, `gitleaks`)
- **Pre-commit hooks**: Block commits containing secrets, enforce code formatting
- **Branch protection**: Require code reviews and signed commits

**Build Stage:**

- **Dockerfile linting**: Validate Dockerfiles against best practices (`hadolint`)
  - No `latest` tags for base images
  - Non-root `USER` instruction
  - No `ADD` when `COPY` suffices
- **Dependency scanning**: Identify vulnerable libraries (Trivy, Snyk, Grype)
- **SBOM generation**: Produce CycloneDX or SPDX bills of materials (Syft, Trivy)
- **Image signing**: Cryptographically sign images after build (cosign)

**Test Stage:**

- **Policy validation**: Test Kubernetes manifests against policies before deployment (`kyverno apply`, `conftest`)
- **Infrastructure scanning**: Scan Helm charts, Terraform, and YAML for misconfigurations (kubescape, checkov)
- **Integration security tests**: DAST scanning against deployed services in staging

**Deploy Stage:**

- **Admission control**: Kubernetes admission webhooks enforce policies at deploy time
- **Image verification**: Signatures and attestations are verified before pods are admitted
- **Canary deployments**: Gradually roll out changes with automatic rollback on failure

```yaml
# Example: GitHub Actions CI/CD pipeline with security gates
name: Secure Build and Deploy
on:
  push:
    branches: [main]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Lint Dockerfile
        uses: hadolint/hadolint-action@v3.1.0
        with:
          dockerfile: Dockerfile

      - name: Build image
        run: docker build -t myregistry.io/myapp:${{ github.sha }} .

      - name: Scan for vulnerabilities
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myregistry.io/myapp:${{ github.sha }}
          format: table
          exit-code: 1
          severity: CRITICAL,HIGH

      - name: Generate SBOM
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myregistry.io/myapp:${{ github.sha }}
          format: cyclonedx
          output: sbom.cdx.json

      - name: Push image
        run: docker push myregistry.io/myapp:${{ github.sha }}

      - name: Sign image
        run: cosign sign myregistry.io/myapp:${{ github.sha }}

      - name: Validate Kubernetes manifests
        run: |
          kyverno apply policies/ --resource manifests/deployment.yaml
```

### Infrastructure as Code Security

**Terraform Security:**

- **tfsec** / **trivy config**: Scan Terraform configurations for security issues
- Common findings: overly permissive security groups, public S3 buckets, unencrypted resources
- For Kubernetes: scan EKS/AKS/GKE Terraform modules for insecure cluster configurations

**Helm Chart Security:**

- **kubescape** can scan Helm charts before they are rendered
- **Checkov** scans Helm templates for Kubernetes misconfigurations
- Common issues: containers running as root, missing resource limits, no NetworkPolicies, privileged containers

```bash
# Scan Terraform files for security issues
trivy config ./terraform/

# Scan a Helm chart
kubescape scan ./charts/myapp/

# Scan rendered Helm templates
helm template myapp ./charts/myapp/ | kubescape scan -

# Validate Helm chart against custom Kyverno policies
helm template myapp ./charts/myapp/ | kyverno apply policies/ --resource -
```

**Key IaC security checks for Kubernetes:**

- Pod Security: `runAsNonRoot`, `readOnlyRootFilesystem`, no `privileged`, `allowPrivilegeEscalation: false`
- Resource limits: CPU and memory limits set for all containers
- Network: NetworkPolicies defined for each namespace
- RBAC: No wildcard permissions, no cluster-admin binding for workloads
- Secrets: No hardcoded secrets in manifests, use external secret operators

### GitOps Security (ArgoCD, Flux)

**GitOps** uses Git as the single source of truth for declarative infrastructure and application configuration. Security benefits include:

- **Audit trail**: Every change is a Git commit with author, timestamp, and approval history
- **Declarative desired state**: Drift from the desired state is automatically detected and corrected
- **Pull-based deployment**: The cluster pulls configuration from Git rather than having CI/CD push directly -- reducing the attack surface
- **Reduced cluster credentials exposure**: Only the GitOps controller needs cluster access, not every CI/CD pipeline

**ArgoCD Security:**

- **RBAC**: ArgoCD has its own RBAC system (AppProjects, roles) to control who can deploy what to which clusters/namespaces
- **SSO integration**: OIDC, LDAP, SAML for ArgoCD authentication
- **Resource allow/deny lists**: Restrict which Kubernetes resource types ArgoCD can manage
- **Sync windows**: Define time windows when deployments are allowed (e.g., no deployments on weekends)
- **Diff auditing**: ArgoCD tracks differences between Git and live state

```yaml
# ArgoCD AppProject restricting deployment scope
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: payment-team
  namespace: argocd
spec:
  description: Payment team project
  sourceRepos:
    - "https://github.com/my-org/payment-*"
  destinations:
    - namespace: "payment-*"
      server: https://kubernetes.default.svc
  # Deny cluster-scoped resources
  clusterResourceBlacklist:
    - group: ""
      kind: Namespace
    - group: "rbac.authorization.k8s.io"
      kind: ClusterRole
    - group: "rbac.authorization.k8s.io"
      kind: ClusterRoleBinding
  # Only allow specific resource types
  namespaceResourceWhitelist:
    - group: "apps"
      kind: Deployment
    - group: ""
      kind: Service
    - group: ""
      kind: ConfigMap
    - group: "networking.k8s.io"
      kind: NetworkPolicy
```

**Flux Security:**

- **Multi-tenancy**: Flux supports tenant isolation with separate source repositories per team
- **Notification controller**: Alerts on deployment events via Slack, Teams, webhooks
- **Image automation**: Automatically updates image tags in Git when new images are available (with policy constraints)
- **SOPS integration**: Encrypted secrets in Git, decrypted at deploy time using KMS

### Policy as Code (OPA/Gatekeeper, Kyverno)

Policy as code engines enforce organizational security standards as programmatic rules evaluated at admission time.

**OPA/Gatekeeper:**

- Uses **Rego** policy language
- **ConstraintTemplates** define parameterized policy logic
- **Constraints** instantiate templates with specific parameters
- Operates as a **validating admission webhook**
- Supports **audit mode** for detecting existing violations without blocking

```yaml
# ConstraintTemplate: Require resource limits
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequiredlimits
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredLimits
      validation:
        openAPIV3Schema:
          type: object
          properties:
            limits:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredlimits
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          required := input.parameters.limits[_]
          not container.resources.limits[required]
          msg := sprintf("Container '%v' must set resource limit for '%v'", [container.name, required])
        }
---
# Constraint: Apply to all pods in production namespaces
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredLimits
metadata:
  name: require-cpu-memory-limits
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    namespaceSelector:
      matchLabels:
        environment: production
  parameters:
    limits:
      - cpu
      - memory
```

**Kyverno:**

- **Kubernetes-native** -- policies are written in YAML, no new language to learn
- Supports **validate**, **mutate**, **generate**, and **verifyImages** rules
- Can **generate** resources automatically (e.g., create a default NetworkPolicy when a namespace is created)
- Supports **policy exceptions** for approved deviations
- Reports violations via **PolicyReports** (Kubernetes custom resources)

```yaml
# Kyverno: Enforce multiple security standards in one policy
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: pod-security-standards
  annotations:
    policies.kyverno.io/title: Pod Security Standards
    policies.kyverno.io/category: Security
spec:
  validationFailureAction: Enforce
  rules:
    - name: run-as-non-root
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "Containers must run as non-root. Set runAsNonRoot to true."
        pattern:
          spec:
            securityContext:
              runAsNonRoot: true

    - name: disallow-privilege-escalation
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "Privilege escalation is not allowed. Set allowPrivilegeEscalation to false."
        pattern:
          spec:
            containers:
              - securityContext:
                  allowPrivilegeEscalation: false

    - name: generate-default-networkpolicy
      match:
        any:
          - resources:
              kinds:
                - Namespace
      generate:
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        name: default-deny-all
        namespace: "{{request.object.metadata.name}}"
        data:
          spec:
            podSelector: {}
            policyTypes:
              - Ingress
              - Egress
```

### Security Scanning Tools

| Tool | Category | What It Scans | Key Features |
|------|----------|---------------|--------------|
| **kube-bench** | Compliance | Cluster configuration | CIS Benchmark checks for control plane, worker nodes, etcd, policies |
| **kubescape** | Compliance + Vulnerability | Cluster, YAML manifests, Helm charts, container images | Multi-framework (CIS, NSA-CISA, MITRE), risk scoring, remediation advice |
| **Trivy** | Vulnerability + Misconfiguration | Container images, filesystems, Git repos, IaC files, Kubernetes | CVE database, SBOM generation, IaC scanning, Kubernetes operator mode |
| **Falco** | Runtime Security | System calls, Kubernetes audit events | Real-time behavioral detection, custom rules, alerting to SIEM/Slack/webhooks |

**kube-bench:**

```bash
# Run as a Kubernetes Job
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml

# View results
kubectl logs -l app=kube-bench
```

**kubescape:**

```bash
# Scan cluster against all frameworks
kubescape scan --submit

# Scan specific workload
kubescape scan workload Deployment/myapp -n production

# Continuous scanning with the kubescape operator
helm repo add kubescape https://kubescape.github.io/helm-charts/
helm install kubescape kubescape/kubescape-operator -n kubescape --create-namespace
```

**Trivy Operator (in-cluster continuous scanning):**

```bash
# Install Trivy Operator
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm install trivy-operator aqua/trivy-operator \
  --namespace trivy-system --create-namespace \
  --set trivy.severity="CRITICAL,HIGH"

# The operator creates VulnerabilityReport CRs for each workload
kubectl get vulnerabilityreports -A
kubectl get configauditreports -A
```

**Falco:**

```yaml
# Falco rule: Detect shell execution in a container
- rule: Terminal shell in container
  desc: >
    Detect when a shell is spawned in a container.
    This may indicate an attacker has gained execution access.
  condition: >
    spawned_process and
    container and
    shell_procs and
    proc.pname != "bash" and
    not user_expected_terminal_shell_in_container_conditions
  output: >
    Shell spawned in container
    (user=%user.name container_id=%container.id
    container_name=%container.name image=%container.image.repository
    shell=%proc.name parent=%proc.pname cmdline=%proc.cmdline)
  priority: WARNING
  tags: [container, shell, mitre_execution]
```

### Admission Webhook Automation

Admission webhooks are the enforcement point for security policies in Kubernetes:

**Validating Admission Webhooks:**

- Evaluate requests and accept or reject them
- Used by: OPA/Gatekeeper, Kyverno, Sigstore policy-controller
- Do not modify the request

**Mutating Admission Webhooks:**

- Modify requests before persistence
- Used for: Injecting security defaults (securityContext, resource limits), sidecar injection (Istio), secret injection (Vault Agent)
- Run before validating webhooks

**Webhook reliability considerations:**

- **Failure policy**: `Ignore` (fail-open) vs `Fail` (fail-closed) -- production clusters typically use `Fail` for security-critical webhooks
- **Timeout**: Set appropriate timeouts (default 10s) to prevent API server blocking
- **Namespace exclusions**: Exclude `kube-system` to prevent breaking cluster operations
- **High availability**: Run webhook servers with multiple replicas and PodDisruptionBudgets

```yaml
# Example: Mutating webhook that injects security defaults
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: security-defaults-webhook
webhooks:
  - name: security-defaults.example.com
    admissionReviewVersions: ["v1"]
    clientConfig:
      service:
        name: security-defaults
        namespace: security-system
        path: /mutate
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
    failurePolicy: Ignore
    sideEffects: None
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values:
            - kube-system
            - kube-public
```

### Remediation Automation

Automated remediation reduces the time between detection and response:

**Image-level remediation:**

- Automatically rebuild and redeploy when base image patches are available
- Flux Image Automation can update image tags in Git when new scanned-clean images are pushed
- Block pods with critical CVEs and auto-create tickets for development teams

**Runtime remediation:**

- **Falco + Falcosidekick**: Falco detects threats and Falcosidekick routes alerts to response systems
  - Kill the offending pod
  - Apply a NetworkPolicy to isolate the pod
  - Trigger a Kubernetes Job for forensic data collection
  - Send alerts to Slack, PagerDuty, or SIEM

```yaml
# Falcosidekick configuration for automated response
config:
  slack:
    webhookurl: "https://hooks.slack.com/services/XXX/YYY/ZZZ"
    minimumpriority: "warning"
  kubernetesPolicyReport:
    enabled: true
    minimumpriority: "warning"
  # Trigger a Kubernetes response action
  functionUrl: "http://remediation-function.security-system.svc:8080"
  minimumpriority: "critical"
```

**Drift detection and correction:**

- GitOps controllers (ArgoCD, Flux) continuously reconcile cluster state with Git
- Manual changes made via `kubectl` are automatically reverted
- Alerts fire when drift is detected, providing an audit trail of unauthorized changes

**Policy violation remediation:**

- Kyverno can **mutate** non-compliant resources to add missing security controls automatically
- Example: Automatically add `readOnlyRootFilesystem: true` if missing, inject resource limits, add default labels

## Practice Example

**Scenario**: Set up a comprehensive security automation pipeline for a Kubernetes cluster that includes CI/CD scanning, policy enforcement, runtime detection, and automated response.

**Step 1: CI/CD pipeline security (pre-deployment)**

```bash
# In CI pipeline: Scan and sign images
# Dockerfile lint
hadolint Dockerfile

# Build
docker build -t myregistry.io/webapp:v3.0.0 .

# Vulnerability scan (fail on CRITICAL/HIGH)
trivy image --exit-code 1 --severity CRITICAL,HIGH myregistry.io/webapp:v3.0.0

# Generate SBOM
trivy image --format cyclonedx -o webapp-sbom.cdx.json myregistry.io/webapp:v3.0.0

# Push and sign
docker push myregistry.io/webapp:v3.0.0
cosign sign myregistry.io/webapp:v3.0.0

# Validate manifests against policies
kyverno apply cluster-policies/ --resource k8s/deployment.yaml
```

**Step 2: Admission control policies (deploy-time)**

```yaml
# Comprehensive Kyverno ClusterPolicy for production
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: production-security-standards
spec:
  validationFailureAction: Enforce
  rules:
    # Verify image signatures
    - name: verify-image-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  environment: production
      verifyImages:
        - imageReferences:
            - "myregistry.io/*"
          attestors:
            - entries:
                - keyless:
                    subject: "ci-bot@my-org.iam.gserviceaccount.com"
                    issuer: "https://accounts.google.com"

    # Enforce pod security
    - name: restrict-security-context
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaceSelector:
                matchLabels:
                  environment: production
      validate:
        message: "Production pods must meet security standards."
        pattern:
          spec:
            securityContext:
              runAsNonRoot: true
              seccompProfile:
                type: RuntimeDefault
            containers:
              - securityContext:
                  allowPrivilegeEscalation: false
                  readOnlyRootFilesystem: true
                  capabilities:
                    drop:
                      - ALL
                resources:
                  limits:
                    cpu: "?*"
                    memory: "?*"
```

**Step 3: Runtime detection (Falco)**

```yaml
# Custom Falco rules for production workloads
- rule: Unexpected Process in Payment Service
  desc: >
    Detect any process execution in payment-service containers
    that is not the expected application process.
  condition: >
    spawned_process and
    container and
    k8s.ns.name = "payment" and
    container.image.repository = "myregistry.io/payment-service" and
    not proc.name in (node, npm, payment-svc)
  output: >
    Unexpected process in payment service
    (process=%proc.name cmdline=%proc.cmdline
    container=%container.name pod=%k8s.pod.name
    namespace=%k8s.ns.name)
  priority: CRITICAL
  tags: [payment, mitre_execution]

- rule: Network Connection to External IP from Payment Pod
  desc: Detect outbound connections from payment pods to non-cluster IPs
  condition: >
    outbound and
    container and
    k8s.ns.name = "payment" and
    not fd.sip in (rfc_1918_addresses)
  output: >
    External network connection from payment pod
    (pod=%k8s.pod.name destination=%fd.sip:%fd.sport
    process=%proc.name)
  priority: WARNING
  tags: [payment, network, mitre_exfiltration]
```

**Step 4: Continuous compliance scanning**

```yaml
# CronJob for scheduled compliance scanning
apiVersion: batch/v1
kind: CronJob
metadata:
  name: weekly-compliance-scan
  namespace: security-system
spec:
  schedule: "0 2 * * 1"  # Every Monday at 2 AM
  jobTemplate:
    spec:
      template:
        spec:
          serviceAccountName: compliance-scanner
          containers:
            - name: kubescape-scan
              image: quay.io/kubescape/kubescape:latest
              command:
                - kubescape
                - scan
                - framework
                - cis-v1.23-t1.0.1,nsa
                - --format
                - json
                - --output
                - /reports/compliance-report.json
              volumeMounts:
                - name: reports
                  mountPath: /reports
          restartPolicy: OnFailure
          volumes:
            - name: reports
              persistentVolumeClaim:
                claimName: compliance-reports-pvc
```

## Key Points to Remember

1. **CI/CD pipeline security** should include scanning at every stage: secret detection in source code, Dockerfile linting at build, vulnerability scanning before push, policy validation before deploy, and image signing after push -- each gate prevents a different class of issue from reaching production.

2. **Policy as code** engines (OPA/Gatekeeper, Kyverno) enforce security standards as Kubernetes admission webhooks -- Gatekeeper uses the Rego language while Kyverno uses native Kubernetes YAML, and both can validate, mutate, and audit resources.

3. **GitOps** (ArgoCD, Flux) provides inherent security benefits: every change has a Git audit trail, deployment credentials stay within the cluster (pull-based model), and drift from desired state is automatically corrected.

4. **Falco** is the de facto runtime security tool for Kubernetes -- it monitors system calls and Kubernetes audit events to detect anomalous behavior in real time, and can trigger automated responses via Falcosidekick.

5. **Trivy** serves multiple roles: container image vulnerability scanning, IaC misconfiguration scanning (Terraform, Helm, Kubernetes YAML), SBOM generation, and in-cluster continuous scanning via the Trivy Operator.

6. **Admission webhooks** have two types: **mutating** (modify requests, run first) and **validating** (accept/reject, run second) -- the `failurePolicy` setting (`Fail` vs `Ignore`) determines whether the API server blocks requests when the webhook is unavailable.

7. **Automated remediation** reduces mean time to respond (MTTR) -- tools like Falcosidekick can automatically isolate compromised pods, GitOps controllers revert unauthorized changes, and Kyverno's mutate rules can inject security defaults into non-compliant resources.

## Study Resources

- [Kubernetes Admission Controllers Documentation](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/)
- [OPA Gatekeeper Documentation](https://open-policy-agent.github.io/gatekeeper/website/docs/)
- [Kyverno Documentation](https://kyverno.io/docs/)
- [Falco Documentation](https://falco.org/docs/)
- [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- [kube-bench Documentation](https://github.com/aquasecurity/kube-bench)
- [kubescape Documentation](https://kubescape.io/docs/)
- [ArgoCD Security Documentation](https://argo-cd.readthedocs.io/en/stable/operator-manual/security/)
- [Flux Security Documentation](https://fluxcd.io/flux/security/)
- [Sigstore / Cosign](https://docs.sigstore.dev/)
- [Checkov for IaC Scanning](https://www.checkov.io/1.Welcome/Quick%20Start.html)

## Hands-On Practice

Complete the practical exercises in the labs directory:

- [Labs: Compliance and Security Frameworks](../../labs/06-compliance-and-security-frameworks/)
