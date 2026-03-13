# Image Repository

[Back to Domain 5: Platform Security](README.md)

## Overview

Container image registries are a critical component of the Kubernetes supply chain, serving as the storage and distribution point for all container images that run in a cluster. Securing these registries -- and the images they contain -- is fundamental to platform security. The KCSA exam tests your understanding of private registries, image scanning for vulnerabilities, image signing and verification, pull policies, and how admission control can enforce image sourcing requirements.

## Key Topics

### Container Image Registries Security

A **container image registry** stores and distributes container images. Securing the registry itself is the first line of defense:

- **Authentication**: All access to the registry should require authentication (username/password, tokens, or certificates)
- **Authorization**: Role-based access control to limit who can push, pull, or delete images
- **Transport security**: All registry communication should use TLS (HTTPS)
- **Audit logging**: Track all image pushes, pulls, and deletions
- **Immutable tags**: Prevent overwriting of image tags to ensure reproducibility

### Private Registries

**Private registries** give organizations control over their image supply chain. Common options:

**Harbor** (CNCF Graduated):

- Enterprise-class registry with vulnerability scanning, content trust, RBAC, and replication
- Supports image signing with Notary/cosign
- Provides built-in vulnerability scanning via Trivy
- Supports replication policies for multi-site deployments

**Docker Registry** (open-source):

- Self-hosted registry that implements the OCI Distribution Specification
- Lighter weight but requires external tools for scanning and signing

**Cloud provider registries**: Amazon ECR, Google Artifact Registry, Azure Container Registry

```yaml
# Kubernetes Secret for authenticating to a private registry
apiVersion: v1
kind: Secret
metadata:
  name: registry-credentials
  namespace: production
type: kubernetes.io/dockerconfigjson
data:
  .dockerconfigjson: <base64-encoded-docker-config>
```

```bash
# Create a registry secret using kubectl
kubectl create secret docker-registry registry-credentials \
  --docker-server=registry.example.com \
  --docker-username=deploy-user \
  --docker-password='s3cur3P@ss' \
  --docker-email=deploy@example.com \
  --namespace=production
```

```yaml
# Pod spec referencing a private registry and imagePullSecrets
apiVersion: v1
kind: Pod
metadata:
  name: app-pod
  namespace: production
spec:
  containers:
    - name: app
      image: registry.example.com/production/my-app:v1.2.3
  imagePullSecrets:
    - name: registry-credentials
```

You can also configure `imagePullSecrets` at the ServiceAccount level so all pods using that service account automatically use the credentials:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: production-sa
  namespace: production
imagePullSecrets:
  - name: registry-credentials
```

### Image Scanning

**Image scanning** identifies known vulnerabilities (CVEs) in container image layers, OS packages, and application dependencies. This should happen at multiple stages:

1. **Build time**: Scan images in CI/CD pipelines before pushing to the registry
2. **Registry level**: Continuous scanning of images stored in the registry
3. **Admission time**: Scan or check scan results before allowing pods to run
4. **Runtime**: Periodic rescanning to catch newly disclosed vulnerabilities

**Trivy** (Aqua Security, CNCF project):

```bash
# Scan a container image for vulnerabilities
trivy image registry.example.com/my-app:v1.2.3

# Scan with severity filter
trivy image --severity HIGH,CRITICAL registry.example.com/my-app:v1.2.3

# Output results in JSON format
trivy image --format json --output results.json registry.example.com/my-app:v1.2.3

# Scan for vulnerabilities and misconfigurations
trivy image --scanners vuln,misconfig registry.example.com/my-app:v1.2.3

# Fail the build if critical vulnerabilities are found
trivy image --exit-code 1 --severity CRITICAL registry.example.com/my-app:v1.2.3

# Scan a local image (not yet pushed)
trivy image --input my-app.tar
```

**Grype** (Anchore):

```bash
# Scan a container image
grype registry.example.com/my-app:v1.2.3

# Scan with severity threshold (fail if high/critical found)
grype registry.example.com/my-app:v1.2.3 --fail-on high

# Output in JSON format
grype registry.example.com/my-app:v1.2.3 -o json
```

### Vulnerability Management

Effective vulnerability management requires a structured approach:

- **Severity classification**: Use CVSS scores (Critical >= 9.0, High >= 7.0, Medium >= 4.0, Low < 4.0)
- **Patching cadence**: Define SLAs for remediation based on severity (e.g., Critical: 24h, High: 7 days)
- **Exception management**: Document and track accepted risks for vulnerabilities that cannot be immediately fixed
- **Base image updates**: Regularly update and rebuild images when base image updates are available
- **Minimal images**: Use distroless or scratch-based images to reduce the vulnerability surface

```bash
# Check for base image updates
# Use crane to inspect image digests
crane digest ubuntu:22.04

# Rebuild with updated base image in CI/CD
docker build --no-cache --pull -t registry.example.com/my-app:v1.2.4 .
```

### Image Signing and Verification

Image signing ensures that only images from trusted sources are deployed. See also [supply-chain-security.md](supply-chain-security.md) for deeper coverage of Sigstore/cosign.

```bash
# Sign an image with cosign
cosign sign --key cosign.key registry.example.com/my-app:v1.2.3

# Verify an image signature
cosign verify --key cosign.pub registry.example.com/my-app:v1.2.3

# Using Docker Content Trust (DCT) with Notary
export DOCKER_CONTENT_TRUST=1
docker push registry.example.com/my-app:v1.2.3  # Automatically signs
docker pull registry.example.com/my-app:v1.2.3  # Verifies signature
```

### Admission Policies for Image Sources

Admission controllers can enforce policies about which images are allowed to run:

```yaml
# Kyverno policy: Only allow images from approved registries
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: validate-registries
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "Images must come from approved registries: registry.example.com or gcr.io/my-project"
        pattern:
          spec:
            containers:
              - image: "registry.example.com/* | gcr.io/my-project/*"
            initContainers:
              - image: "registry.example.com/* | gcr.io/my-project/*"
```

```yaml
# OPA Gatekeeper ConstraintTemplate: Deny images with 'latest' tag
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sdisallowedtags
spec:
  crd:
    spec:
      names:
        kind: K8sDisallowedTags
      validation:
        openAPIV3Schema:
          type: object
          properties:
            tags:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sdisallowedtags

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          tag := split(container.image, ":")[1]
          tag == input.parameters.tags[_]
          msg := sprintf("Container '%v' uses disallowed tag '%v'", [container.name, tag])
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not contains(container.image, ":")
          msg := sprintf("Container '%v' must specify an explicit image tag", [container.name])
        }
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sDisallowedTags
metadata:
  name: no-latest-tag
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
  parameters:
    tags: ["latest"]
```

### Content Trust

**Content trust** ensures that the images you pull are exactly what the publisher intended:

- **Docker Content Trust (DCT)**: Uses Notary to sign and verify image tags
- **Cosign**: Signs images by digest using Sigstore infrastructure
- **Notation** (CNCF project): OCI-native artifact signing specification

Key difference: DCT signs **tags**, while cosign signs **digests**. Digest-based signing is more secure because tags are mutable (can be re-pointed), while digests are immutable.

### Registry Access Control

- **Namespace isolation**: Organize images into projects/namespaces with separate access controls
- **Robot accounts**: Use dedicated service accounts for CI/CD pipelines (not personal credentials)
- **Token expiration**: Use short-lived tokens for registry access
- **IP allowlisting**: Restrict registry access to known CI/CD and cluster IP ranges
- **Read-only access**: Production clusters should only have pull access, never push access

### Image Pull Policies

Kubernetes supports three **imagePullPolicy** settings that control when the kubelet pulls images:

| Policy | Behavior | Use Case |
|--------|----------|----------|
| **Always** | Pull the image every time a pod starts | Ensures latest content for mutable tags; required for `:latest` |
| **IfNotPresent** | Pull only if the image is not already cached on the node | Default for images with explicit tags; reduces network traffic |
| **Never** | Never pull; use only cached images | Air-gapped environments; pre-loaded images |

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  containers:
    - name: app
      image: registry.example.com/my-app:v1.2.3@sha256:abc123...
      imagePullPolicy: Always  # Always verify the image from the registry
```

**Security best practices for pull policies**:

- Use **`Always`** in production to ensure you always get the expected image (especially important when using mutable tags)
- Reference images by **digest** (`@sha256:...`) for maximum security -- this is immutable
- The **`AlwaysPullImages`** admission controller forces `imagePullPolicy: Always` on all pods, preventing use of cached images that a user may not have pull access to
- Avoid the **`Never`** policy in production unless operating in an air-gapped environment with a pre-validated image cache

### Registry Mirroring

**Registry mirroring** creates local copies of remote registries to improve availability, reduce latency, and provide a security boundary:

```bash
# containerd configuration for registry mirroring
# /etc/containerd/config.toml
```

```toml
# containerd registry mirror configuration
[plugins."io.containerd.grpc.v1.cri".registry.mirrors]
  [plugins."io.containerd.grpc.v1.cri".registry.mirrors."docker.io"]
    endpoint = ["https://mirror.example.com", "https://registry-1.docker.io"]
  [plugins."io.containerd.grpc.v1.cri".registry.mirrors."gcr.io"]
    endpoint = ["https://mirror.example.com/gcr"]
```

Benefits of registry mirroring:

- **Reduced external dependencies**: The cluster does not depend on external registries being available
- **Network security**: Only the mirror needs external network access; cluster nodes pull from the internal mirror
- **Scanning gateway**: All images can be scanned at the mirror before being made available to the cluster
- **Bandwidth efficiency**: Images are pulled from external sources once and cached locally

## Practice Example

**Scenario**: You are setting up a production Kubernetes cluster that must only run scanned, signed images from your organization's private Harbor registry.

### Step 1: Configure Harbor with scanning and content trust

```bash
# Enable automatic scanning in Harbor (via Harbor UI or API)
curl -X PUT "https://harbor.example.com/api/v2.0/projects/production" \
  -H "Content-Type: application/json" \
  -u "admin:Harbor12345" \
  -d '{
    "metadata": {
      "auto_scan": "true",
      "prevent_vul": "true",
      "severity": "high"
    }
  }'
```

### Step 2: Create registry credentials in Kubernetes

```bash
kubectl create secret docker-registry harbor-creds \
  --docker-server=harbor.example.com \
  --docker-username=k8s-puller \
  --docker-password='pull-only-token' \
  --namespace=production
```

### Step 3: Deploy admission policy to restrict image sources

```yaml
# restrict-registries.yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-to-harbor
spec:
  validationFailureAction: Enforce
  rules:
    - name: only-harbor-images
      match:
        any:
          - resources:
              kinds:
                - Pod
      validate:
        message: "All images must come from harbor.example.com and use a digest reference."
        pattern:
          spec:
            containers:
              - image: "harbor.example.com/*"
            =(initContainers):
              - image: "harbor.example.com/*"
            =(ephemeralContainers):
              - image: "harbor.example.com/*"
```

```bash
kubectl apply -f restrict-registries.yaml
```

### Step 4: Test the policy

```bash
# This should be DENIED (image from Docker Hub)
kubectl run test-denied --image=nginx:latest -n production
# Error: "All images must come from harbor.example.com and use a digest reference."

# This should be ALLOWED
kubectl run test-allowed \
  --image=harbor.example.com/production/nginx:1.25.3 \
  -n production
```

## Key Points to Remember

- **Private registries** (like Harbor) provide centralized control over image distribution with built-in scanning, signing, RBAC, and replication capabilities.
- **Image scanning** should happen at multiple stages: build time (CI/CD), in the registry (continuous), at admission time (policy enforcement), and at runtime (periodic rescans). Trivy and Grype are the most widely used open-source scanners.
- **imagePullPolicy: Always** combined with the **AlwaysPullImages** admission controller ensures that cached images cannot be used to bypass registry access controls.
- **Reference images by digest** (`@sha256:...`) rather than tag for maximum security, since tags are mutable and can be re-pointed to different image content.
- **Registry mirroring** reduces external dependencies, provides a scanning gateway, and improves availability for air-gapped or security-sensitive environments.
- **Admission policies** (via Kyverno or OPA Gatekeeper) should enforce approved registries, disallow the `latest` tag, and optionally require image signatures.
- **imagePullSecrets** can be configured per-pod or per-ServiceAccount; the ServiceAccount approach is preferred for consistent, organization-wide credential management.

## Study Resources

- [Kubernetes: Images](https://kubernetes.io/docs/concepts/containers/images/)
- [Kubernetes: Pull an Image from a Private Registry](https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/)
- [Kubernetes: AlwaysPullImages Admission Controller](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#alwayspullimages)
- [Harbor Documentation](https://goharbor.io/docs/)
- [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- [Cosign Documentation](https://docs.sigstore.dev/)
- [OCI Distribution Specification](https://github.com/opencontainers/distribution-spec)

## Hands-On Practice

Practice exercises for image repository security are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
