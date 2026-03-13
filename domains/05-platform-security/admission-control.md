# Admission Control

[Back to Domain 5: Platform Security](README.md)

## Overview

Admission controllers are plugins that intercept requests to the Kubernetes API server after authentication and authorization but before the object is persisted to etcd. They are the final enforcement point for security policies in the Kubernetes request lifecycle, capable of validating, mutating, or rejecting requests. The KCSA exam expects you to understand built-in admission controllers, the difference between validating and mutating webhooks, and how external policy engines like OPA Gatekeeper and Kyverno extend admission control for comprehensive policy enforcement.

## Key Topics

### Admission Controllers Overview

**Admission controllers** sit in the API server request pipeline between authorization and persistence:

```
Client Request -> Authentication -> Authorization -> Mutating Admission -> Validating Admission -> etcd
```

Two phases of admission:

1. **Mutating admission**: Can modify (mutate) the incoming object. Runs first so that validators see the final state.
2. **Validating admission**: Can only accept or reject the object. Cannot modify it.

Some controllers are both mutating and validating.

```bash
# List enabled admission controllers on the API server
kubectl exec -n kube-system kube-apiserver-<node> -- \
  kube-apiserver --help 2>&1 | grep enable-admission-plugins

# Check which admission plugins are enabled
# In /etc/kubernetes/manifests/kube-apiserver.yaml, look for:
# --enable-admission-plugins=NodeRestriction,PodSecurity,...

# Default enabled admission controllers in Kubernetes v1.30 include:
# CertificateApproval, CertificateSigning, CertificateSubjectRestriction,
# DefaultIngressClass, DefaultStorageClass, DefaultTolerationSeconds,
# LimitRanger, MutatingAdmissionWebhook, NamespaceLifecycle,
# PersistentVolumeClaimResize, PodSecurity, Priority,
# ResourceQuota, RuntimeClass, ServiceAccount,
# StorageObjectInUseProtection, TaintNodesByCondition,
# ValidatingAdmissionPolicy, ValidatingAdmissionWebhook
```

### Built-in Admission Controllers

#### NodeRestriction

**NodeRestriction** limits what a kubelet can modify, preventing a compromised node from affecting other nodes or the broader cluster.

Restrictions enforced:

- A kubelet can only modify its **own** Node object
- A kubelet can only modify pods **bound to its own node**
- A kubelet cannot modify labels with the `node-restriction.kubernetes.io/` prefix on its Node object
- A kubelet cannot add labels to a Node in the `kubernetes.io/` or `k8s.io/` namespace (except a defined set of allowed labels)

```yaml
# API server manifest -- enable NodeRestriction
# /etc/kubernetes/manifests/kube-apiserver.yaml
spec:
  containers:
    - command:
        - kube-apiserver
        - --enable-admission-plugins=NodeRestriction
```

#### PodSecurity

**PodSecurity** (GA in v1.25) enforces the **Pod Security Standards** at the namespace level. It replaced the deprecated PodSecurityPolicy (removed in v1.25).

Three security levels:

| Level | Description |
|-------|-------------|
| **Privileged** | Unrestricted; no security restrictions applied |
| **Baseline** | Minimally restrictive; prevents known privilege escalations |
| **Restricted** | Heavily restricted; follows current pod hardening best practices |

Three enforcement modes:

| Mode | Behavior |
|------|----------|
| **enforce** | Policy violations cause pod rejection |
| **audit** | Policy violations are recorded in the audit log but allowed |
| **warn** | Policy violations trigger warnings to the user but are allowed |

```yaml
# Namespace with Pod Security Standards enforced
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    # Enforce the restricted standard -- reject non-compliant pods
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30

    # Audit the restricted standard -- log violations
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.30

    # Warn at the restricted standard -- show warnings to users
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.30
```

```yaml
# A pod that complies with the "restricted" standard
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
  namespace: production
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: registry.example.com/app:v1.0.0
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        capabilities:
          drop:
            - ALL
      resources:
        limits:
          memory: "256Mi"
          cpu: "500m"
        requests:
          memory: "128Mi"
          cpu: "250m"
```

```bash
# Test pod security enforcement with a dry-run
kubectl label --dry-run=server --overwrite ns production \
  pod-security.kubernetes.io/enforce=restricted
# This shows which existing pods would violate the restricted standard
```

#### ResourceQuota

**ResourceQuota** limits aggregate resource consumption per namespace, preventing resource exhaustion attacks (denial of service):

```yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: production-quota
  namespace: production
spec:
  hard:
    # Compute resources
    requests.cpu: "10"
    requests.memory: "20Gi"
    limits.cpu: "20"
    limits.memory: "40Gi"

    # Object counts
    pods: "50"
    services: "20"
    services.loadbalancers: "2"    # Limit external exposure
    services.nodeports: "0"        # Disallow NodePort services
    secrets: "100"
    configmaps: "100"
    persistentvolumeclaims: "20"

    # Prevent creation of specific resource types
    count/deployments.apps: "20"
    count/cronjobs.batch: "5"
```

#### LimitRanger

**LimitRanger** sets default, minimum, and maximum resource constraints for containers in a namespace:

```yaml
apiVersion: v1
kind: LimitRange
metadata:
  name: container-limits
  namespace: production
spec:
  limits:
    - type: Container
      default:          # Default limits if not specified
        cpu: "500m"
        memory: "256Mi"
      defaultRequest:   # Default requests if not specified
        cpu: "100m"
        memory: "128Mi"
      max:              # Maximum allowed
        cpu: "2"
        memory: "2Gi"
      min:              # Minimum allowed
        cpu: "50m"
        memory: "64Mi"
    - type: Pod
      max:
        cpu: "4"
        memory: "4Gi"
    - type: PersistentVolumeClaim
      max:
        storage: "50Gi"
      min:
        storage: "1Gi"
```

#### AlwaysPullImages

**AlwaysPullImages** forces all pods to have `imagePullPolicy: Always`, regardless of what is specified in the pod spec. This prevents two security issues:

1. **Credential bypass**: Without this controller, a pod could use a cached image that it does not have credentials to pull
2. **Image tampering**: Ensures the image is always fetched from the registry, where it can be scanned and verified

```yaml
# Enable AlwaysPullImages in the API server
# /etc/kubernetes/manifests/kube-apiserver.yaml
spec:
  containers:
    - command:
        - kube-apiserver
        - --enable-admission-plugins=NodeRestriction,PodSecurity,AlwaysPullImages
```

### Validating vs Mutating Webhooks

**Admission webhooks** extend the admission control pipeline by calling external HTTP services (webhooks) to make admission decisions.

| Type | Can Modify Object | Can Reject Object | Execution Order |
|------|-------------------|-------------------|-----------------|
| **MutatingAdmissionWebhook** | Yes | Yes | Runs first |
| **ValidatingAdmissionWebhook** | No | Yes | Runs after mutating |

```yaml
# Mutating Admission Webhook Configuration
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: inject-sidecar
webhooks:
  - name: sidecar-injector.example.com
    admissionReviewVersions: ["v1"]
    sideEffects: None
    clientConfig:
      service:
        name: sidecar-injector
        namespace: system
        path: "/mutate"
      caBundle: <base64-encoded-CA-cert>
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
    namespaceSelector:
      matchLabels:
        sidecar-injection: enabled
    failurePolicy: Fail  # Reject if webhook is unreachable
    timeoutSeconds: 10
```

```yaml
# Validating Admission Webhook Configuration
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: validate-pod-security
webhooks:
  - name: pod-validator.example.com
    admissionReviewVersions: ["v1"]
    sideEffects: None
    clientConfig:
      service:
        name: pod-validator
        namespace: system
        path: "/validate"
      caBundle: <base64-encoded-CA-cert>
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
    failurePolicy: Fail     # Reject if webhook is unreachable
    matchPolicy: Equivalent # Match both exact and equivalent resources
    timeoutSeconds: 10
```

### ValidatingAdmissionPolicy (Kubernetes-native, v1.30 GA)

**ValidatingAdmissionPolicy** provides in-process validation using CEL (Common Expression Language) expressions, eliminating the need for external webhooks for simple policies:

```yaml
# ValidatingAdmissionPolicy: Require non-root containers
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-non-root
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  validations:
    - expression: "object.spec.containers.all(c, has(c.securityContext) && has(c.securityContext.runAsNonRoot) && c.securityContext.runAsNonRoot == true)"
      message: "All containers must set securityContext.runAsNonRoot to true"
    - expression: "object.spec.containers.all(c, has(c.securityContext) && has(c.securityContext.allowPrivilegeEscalation) && c.securityContext.allowPrivilegeEscalation == false)"
      message: "All containers must set securityContext.allowPrivilegeEscalation to false"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: require-non-root-binding
spec:
  policyName: require-non-root
  validationActions: [Deny]
  matchResources:
    namespaceSelector:
      matchLabels:
        environment: production
```

### Dynamic Admission Control

Dynamic admission control allows adding webhook-based admission controllers without recompiling or restarting the API server:

- **Registration**: Webhooks are registered by creating `MutatingWebhookConfiguration` or `ValidatingWebhookConfiguration` resources
- **Matching**: Rules specify which API requests trigger the webhook (by group, version, resource, operation)
- **Namespace selector**: Can target specific namespaces using label selectors
- **Object selector**: Can target specific objects using label selectors

### OPA Gatekeeper

**OPA Gatekeeper** integrates the Open Policy Agent (OPA) with Kubernetes admission control. It uses the **Rego** policy language and a CRD-based model (ConstraintTemplates and Constraints).

```yaml
# ConstraintTemplate: Define a reusable policy template
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequiredlabels
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredLabels
      validation:
        openAPIV3Schema:
          type: object
          properties:
            labels:
              type: array
              items:
                type: string
              description: "List of required labels"
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredlabels

        violation[{"msg": msg, "details": {"missing_labels": missing}}] {
          provided := {label | input.review.object.metadata.labels[label]}
          required := {label | label := input.parameters.labels[_]}
          missing := required - provided
          count(missing) > 0
          msg := sprintf("Resource is missing required labels: %v", [missing])
        }
```

```yaml
# Constraint: Apply the template with specific parameters
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredLabels
metadata:
  name: require-team-label
spec:
  enforcementAction: deny  # deny, dryrun, or warn
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Namespace"]
      - apiGroups: ["apps"]
        kinds: ["Deployment"]
    excludedNamespaces:
      - kube-system
      - gatekeeper-system
  parameters:
    labels:
      - "team"
      - "environment"
      - "cost-center"
```

```yaml
# Gatekeeper: Deny containers without resource limits
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8scontainerlimits
spec:
  crd:
    spec:
      names:
        kind: K8sContainerLimits
      validation:
        openAPIV3Schema:
          type: object
          properties:
            cpu:
              type: string
            memory:
              type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8scontainerlimits

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.resources.limits.cpu
          msg := sprintf("Container '%v' must have CPU limits", [container.name])
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.resources.limits.memory
          msg := sprintf("Container '%v' must have memory limits", [container.name])
        }
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sContainerLimits
metadata:
  name: container-must-have-limits
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces:
      - kube-system
```

### Kyverno for Policy Enforcement

**Kyverno** (CNCF project) is a Kubernetes-native policy engine that uses Kubernetes resource definitions (no new language to learn):

```yaml
# Kyverno ClusterPolicy: Require resource limits on all containers
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-resource-limits
spec:
  validationFailureAction: Enforce  # Enforce or Audit
  background: true
  rules:
    - name: check-resource-limits
      match:
        any:
          - resources:
              kinds:
                - Pod
      exclude:
        any:
          - resources:
              namespaces:
                - kube-system
      validate:
        message: "All containers must have CPU and memory limits defined."
        pattern:
          spec:
            containers:
              - resources:
                  limits:
                    cpu: "?*"
                    memory: "?*"
```

```yaml
# Kyverno: Mutate -- add default labels to all pods
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: add-default-labels
spec:
  rules:
    - name: add-labels
      match:
        any:
          - resources:
              kinds:
                - Pod
      mutate:
        patchStrategicMerge:
          metadata:
            labels:
              +(managed-by): "kyverno"
              +(environment): "production"
```

```yaml
# Kyverno: Generate -- auto-create NetworkPolicy for new namespaces
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: default-deny-networkpolicy
spec:
  rules:
    - name: generate-default-deny
      match:
        any:
          - resources:
              kinds:
                - Namespace
      exclude:
        any:
          - resources:
              names:
                - kube-system
                - kube-public
                - default
      generate:
        synchronize: true
        apiVersion: networking.k8s.io/v1
        kind: NetworkPolicy
        name: default-deny
        namespace: "{{request.object.metadata.name}}"
        data:
          spec:
            podSelector: {}
            policyTypes:
              - Ingress
              - Egress
```

```yaml
# Kyverno: Verify image signatures
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signatures
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: verify-cosign-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - imageReferences:
            - "registry.example.com/*"
          attestors:
            - count: 1
              entries:
                - keys:
                    publicKeys: |-
                      -----BEGIN PUBLIC KEY-----
                      MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
                      -----END PUBLIC KEY-----
```

### Common Admission Policies

Frequently implemented admission policies:

| Policy | Purpose | Tool |
|--------|---------|------|
| **Image allowlist** | Only allow images from approved registries | Kyverno, Gatekeeper |
| **Disallow latest tag** | Prevent use of mutable `latest` tag | Kyverno, Gatekeeper |
| **Require labels** | Enforce mandatory labels (team, environment, cost-center) | Kyverno, Gatekeeper |
| **Resource limits** | Require CPU/memory limits on all containers | Kyverno, Gatekeeper, LimitRanger |
| **Disallow privileged** | Prevent privileged containers | PodSecurity, Kyverno, Gatekeeper |
| **Require non-root** | Force containers to run as non-root | PodSecurity, Kyverno, Gatekeeper |
| **Disallow host namespace** | Prevent hostNetwork, hostPID, hostIPC | PodSecurity, Kyverno, Gatekeeper |
| **Verify image signatures** | Require signed images from trusted sources | Kyverno, Connaisseur |
| **Disallow NodePort** | Prevent creation of NodePort services | Kyverno, Gatekeeper, ResourceQuota |
| **Require read-only root FS** | Force readOnlyRootFilesystem on containers | Kyverno, Gatekeeper |

### Webhook Security

Securing the admission webhook infrastructure itself is critical -- a compromised webhook can approve malicious workloads or block legitimate ones.

**TLS for webhooks**:

- Webhooks must serve HTTPS; the API server validates the webhook's TLS certificate
- The `caBundle` field in the webhook configuration specifies the CA that signed the webhook's certificate
- cert-manager can automate certificate management for webhooks

```yaml
# cert-manager Certificate for an admission webhook
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: webhook-tls
  namespace: system
spec:
  secretName: webhook-tls-secret
  duration: 8760h  # 1 year
  renewBefore: 720h  # 30 days
  dnsNames:
    - my-webhook.system.svc
    - my-webhook.system.svc.cluster.local
  issuerRef:
    name: cluster-ca-issuer
    kind: ClusterIssuer
```

**failurePolicy**:

| Value | Behavior | Use Case |
|-------|----------|----------|
| **Fail** | Reject the request if the webhook is unreachable | Security-critical policies (default) |
| **Ignore** | Allow the request if the webhook is unreachable | Non-critical policies; prevents outages |

```yaml
# Webhook with Fail policy and reinvocation for security-critical policies
webhooks:
  - name: security-policy.example.com
    failurePolicy: Fail         # Reject if webhook is down
    timeoutSeconds: 10          # Max time to wait for webhook response
    reinvocationPolicy: IfNeeded  # Re-invoke if other webhooks modify the object
    sideEffects: None           # Webhook has no side effects
    admissionReviewVersions: ["v1"]
```

**Best practices for webhook security**:

- Always use **`failurePolicy: Fail`** for security-critical webhooks
- Set appropriate **`timeoutSeconds`** (default 10s; max 30s) to prevent API server slowdowns
- Use **`namespaceSelector`** to exclude critical namespaces (`kube-system`) from potentially disruptive webhooks
- Ensure the webhook service is **highly available** (multiple replicas, PodDisruptionBudget)
- Monitor webhook **latency and error rates** -- a slow or failing webhook affects all matched API requests
- Use **`sideEffects: None`** to indicate the webhook has no external effects (required for dry-run support)

```yaml
# PodDisruptionBudget for webhook availability
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: webhook-pdb
  namespace: system
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: admission-webhook
```

## Practice Example

**Scenario**: Implement a comprehensive admission control strategy for a production namespace that enforces pod security standards, requires resource limits, restricts image sources, and ensures all deployments have required labels.

### Step 1: Apply Pod Security Standards to the namespace

```yaml
# namespace.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.30
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
    environment: production
```

### Step 2: Set resource quotas and limits

```yaml
# resource-controls.yaml
apiVersion: v1
kind: ResourceQuota
metadata:
  name: production-quota
  namespace: production
spec:
  hard:
    pods: "100"
    requests.cpu: "50"
    requests.memory: "100Gi"
    limits.cpu: "100"
    limits.memory: "200Gi"
    services.nodeports: "0"  # No NodePort services
---
apiVersion: v1
kind: LimitRange
metadata:
  name: default-limits
  namespace: production
spec:
  limits:
    - type: Container
      default:
        cpu: "500m"
        memory: "256Mi"
      defaultRequest:
        cpu: "100m"
        memory: "128Mi"
      max:
        cpu: "4"
        memory: "8Gi"
```

### Step 3: Deploy Kyverno policies

```yaml
# kyverno-policies.yaml

# Policy 1: Restrict image registries
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-registries
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-image-source
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - production
      validate:
        message: "Images must come from registry.example.com"
        pattern:
          spec:
            containers:
              - image: "registry.example.com/*"
            =(initContainers):
              - image: "registry.example.com/*"
---
# Policy 2: Disallow latest tag
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-latest-tag
spec:
  validationFailureAction: Enforce
  rules:
    - name: no-latest
      match:
        any:
          - resources:
              kinds:
                - Pod
              namespaces:
                - production
      validate:
        message: "The ':latest' tag is not allowed. Use a specific version tag."
        pattern:
          spec:
            containers:
              - image: "!*:latest"
---
# Policy 3: Require labels on Deployments
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-labels
spec:
  validationFailureAction: Enforce
  rules:
    - name: check-labels
      match:
        any:
          - resources:
              kinds:
                - Deployment
              namespaces:
                - production
      validate:
        message: "Deployments must have 'team', 'environment', and 'app' labels."
        pattern:
          metadata:
            labels:
              team: "?*"
              environment: "?*"
              app: "?*"
```

### Step 4: Test the policies

```bash
# Apply all resources
kubectl apply -f namespace.yaml
kubectl apply -f resource-controls.yaml
kubectl apply -f kyverno-policies.yaml

# Test 1: Privileged pod should be REJECTED (by PodSecurity)
kubectl run priv-test --image=registry.example.com/test:v1 \
  --overrides='{"spec":{"containers":[{"name":"test","image":"registry.example.com/test:v1","securityContext":{"privileged":true}}]}}' \
  -n production
# Error: violates PodSecurity "restricted:v1.30"

# Test 2: Image from unauthorized registry should be REJECTED (by Kyverno)
kubectl run docker-test --image=nginx:1.25 -n production
# Error: "Images must come from registry.example.com"

# Test 3: Image with latest tag should be REJECTED (by Kyverno)
kubectl run latest-test --image=registry.example.com/app:latest -n production
# Error: "The ':latest' tag is not allowed"

# Test 4: Deployment without required labels should be REJECTED (by Kyverno)
kubectl create deployment test --image=registry.example.com/app:v1.0.0 -n production
# Error: "Deployments must have 'team', 'environment', and 'app' labels"

# Test 5: Compliant pod should be ALLOWED
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
  namespace: production
  labels:
    app: test
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: registry.example.com/app:v1.0.0
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "500m"
          memory: "256Mi"
        requests:
          cpu: "100m"
          memory: "128Mi"
EOF
# pod/compliant-pod created
```

## Key Points to Remember

- **Admission controllers** execute in two phases: mutating (can modify objects, runs first) then validating (can only accept/reject, runs second). This ordering ensures validators see the final mutated state of the object.
- **PodSecurity admission** (GA in v1.25, replaces PodSecurityPolicy) enforces three levels of pod security standards: Privileged, Baseline, and Restricted. It is configured via namespace labels and supports enforce, audit, and warn modes.
- **OPA Gatekeeper** uses Rego policy language with a ConstraintTemplate/Constraint model, while **Kyverno** uses native Kubernetes YAML with no new language. Both can validate, mutate, and generate resources. Kyverno additionally supports image verification.
- **`failurePolicy: Fail`** should be used for security-critical webhooks -- this ensures that if the webhook is unreachable, the request is rejected rather than silently allowed. Use `Ignore` only for non-security-critical policies.
- **AlwaysPullImages** admission controller forces `imagePullPolicy: Always` on all pods, preventing use of cached images that the user might not have credentials to pull -- an important security control in multi-tenant clusters.
- **ValidatingAdmissionPolicy** (GA in v1.30) provides in-process policy validation using CEL expressions, eliminating the need for external webhook servers for simple policies. This reduces latency and operational complexity.
- **ResourceQuota** and **LimitRanger** are built-in admission controllers that prevent resource exhaustion. Use ResourceQuota to set aggregate namespace limits (including disallowing NodePort services with `services.nodeports: "0"`) and LimitRanger to set per-container defaults and bounds.

## Study Resources

- [Kubernetes Admission Controllers Reference](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/)
- [Dynamic Admission Control](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
- [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- [OPA Gatekeeper Documentation](https://open-policy-agent.github.io/gatekeeper/website/docs/)
- [Kyverno Documentation](https://kyverno.io/docs/)
- [Resource Quotas](https://kubernetes.io/docs/concepts/policy/resource-quotas/)
- [Limit Ranges](https://kubernetes.io/docs/concepts/policy/limit-range/)

## Hands-On Practice

Practice exercises for admission control are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
