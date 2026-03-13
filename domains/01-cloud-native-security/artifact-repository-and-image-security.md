# Artifact Repository and Image Security

## Overview

Container images are the primary deployment artifact in cloud native environments, making image security a critical part of the software supply chain. A compromised or vulnerable image can introduce security flaws into every environment where it is deployed. This topic covers the full lifecycle of image security -- from building minimal, secure base images, to scanning for vulnerabilities, signing images for provenance verification, enforcing trusted registry policies, and generating Software Bills of Materials (SBOMs) for supply chain transparency.

For the KCSA exam, you must understand the tools, techniques, and policies that ensure only trusted, scanned, and signed images run in your Kubernetes clusters.

## Key Topics

### Container Image Scanning

**Image scanning** analyzes container images for known vulnerabilities (CVEs), misconfigurations, embedded secrets, and outdated packages. Scanning should occur at multiple points in the lifecycle:

```
Build-time           Registry             Runtime
Scanning             Scanning              Scanning
+----------+       +----------+         +-----------+
| CI/CD    |       | Registry |         | Admission |
| Pipeline |------>| (stored  |-------->| Controller|
| (before  |       |  images) |         | (before   |
|  push)   |       |          |         |  deploy)  |
+----------+       +----------+         +-----------+
     |                  |                     |
     v                  v                     v
  Block build       Alert on new         Block pod
  if critical       CVEs in stored       creation if
  CVEs found        images               image fails
                                         policy
```

**What scanners detect:**

- **Known vulnerabilities (CVEs)** -- matching installed packages against vulnerability databases (NVD, GitHub Advisory)
- **Misconfigurations** -- Dockerfile anti-patterns (running as root, unnecessary packages)
- **Embedded secrets** -- API keys, passwords, tokens in image layers
- **License compliance** -- identifying open-source licenses in dependencies
- **Malware** -- known malicious binaries or scripts

#### Trivy

**Trivy** (by Aqua Security) is the most widely used open-source vulnerability scanner for container images, filesystems, and IaC configurations.

```bash
# Scan an image for vulnerabilities
trivy image nginx:1.25

# Scan with severity filter
trivy image --severity HIGH,CRITICAL nginx:1.25

# Scan and fail if critical vulnerabilities found (CI/CD use)
trivy image --exit-code 1 --severity CRITICAL myapp:v1.0

# Output in JSON format
trivy image --format json --output results.json myapp:v1.0

# Scan a local image (not yet pushed)
trivy image --input myapp.tar

# Scan for secrets and misconfigurations
trivy image --scanners vuln,secret,misconfig myapp:v1.0
```

**Example Trivy output:**

```
myapp:v1.0 (alpine 3.18.4)
===========================
Total: 3 (HIGH: 2, CRITICAL: 1)

+-----------+------------------+----------+-------------------+---------------+
|  Library  | Vulnerability    | Severity | Installed Version | Fixed Version |
+-----------+------------------+----------+-------------------+---------------+
| libcrypto | CVE-2024-0727    | HIGH     | 3.1.4-r1          | 3.1.4-r3      |
| libssl    | CVE-2024-0727    | HIGH     | 3.1.4-r1          | 3.1.4-r3      |
| curl      | CVE-2023-46218   | CRITICAL | 8.4.0-r0          | 8.5.0-r0      |
+-----------+------------------+----------+-------------------+---------------+
```

#### Grype

**Grype** (by Anchore) is another popular open-source vulnerability scanner, often paired with Syft for SBOM generation.

```bash
# Scan an image
grype nginx:1.25

# Scan with severity threshold (fail on high or critical)
grype nginx:1.25 --fail-on high

# Output in JSON format
grype nginx:1.25 -o json > results.json

# Scan from an SBOM
grype sbom:./sbom.spdx.json
```

---

### Image Signing and Verification

**Image signing** provides cryptographic proof that an image was built by a trusted entity and has not been tampered with. **Verification** ensures that only signed images are deployed.

#### cosign (Sigstore)

**cosign** is the most widely adopted tool for signing and verifying container images. It is part of the Sigstore project.

**Signing workflow:**

```
Developer       CI/CD Pipeline       Registry          Kubernetes
    |                 |                  |                  |
    |  push code      |                  |                  |
    +---------------->|                  |                  |
    |                 | build image      |                  |
    |                 +----------------->|                  |
    |                 | sign image       |                  |
    |                 | (cosign sign)    |                  |
    |                 +----------------->| (signature       |
    |                 |                  |  stored as tag)  |
    |                 |                  |                  |
    |                 |                  |  deploy request  |
    |                 |                  |<-----------------+
    |                 |                  |  verify signature|
    |                 |                  +----------------->|
    |                 |                  |  (admission      |
    |                 |                  |   controller)    |
```

**Example -- Signing and verifying with cosign:**

```bash
# Generate a key pair
cosign generate-key-pair

# Sign an image
cosign sign --key cosign.key registry.example.com/myapp:v1.0

# Verify an image signature
cosign verify --key cosign.pub registry.example.com/myapp:v1.0

# Keyless signing (using OIDC identity, e.g., GitHub Actions)
cosign sign registry.example.com/myapp:v1.0
# (No --key flag; uses OIDC token from CI environment)

# Verify keyless signature
cosign verify \
  --certificate-identity=https://github.com/myorg/myrepo/.github/workflows/build.yml@refs/heads/main \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  registry.example.com/myapp:v1.0
```

#### Notary / Docker Content Trust

**Notary** is an older image signing framework that implements The Update Framework (TUF). Docker Content Trust (DCT) is built on Notary.

```bash
# Enable Docker Content Trust
export DOCKER_CONTENT_TRUST=1

# Push a signed image (automatically signs on push)
docker push registry.example.com/myapp:v1.0

# Pull only signed images
docker pull registry.example.com/myapp:v1.0
```

> **Exam tip:** cosign (Sigstore) is the modern, preferred approach for image signing in the cloud native ecosystem. Know the difference between key-based and keyless signing.

---

### Trusted Registries and Image Policies

**Trusted registries** are approved container registries from which images may be pulled. Enforcing trusted registry policies ensures that only images from known, secure sources are deployed.

**Enforcement mechanisms:**

1. **Admission controllers** -- validate image sources before pod creation
2. **OPA Gatekeeper / Kyverno** -- policy engines that can enforce registry restrictions
3. **ImagePolicyWebhook** -- built-in Kubernetes admission webhook for image policies

**Example -- Kyverno policy to restrict image sources:**

```yaml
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
      message: "Images must come from approved registries."
      pattern:
        spec:
          containers:
          - image: "registry.company.com/* | gcr.io/distroless/*"
          initContainers:
          - image: "registry.company.com/* | gcr.io/distroless/*"
```

**Example -- OPA Gatekeeper constraint for trusted registries:**

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sAllowedRepos
metadata:
  name: allowed-repos
spec:
  match:
    kinds:
    - apiGroups: [""]
      kinds: ["Pod"]
    excludedNamespaces:
    - kube-system
  parameters:
    repos:
    - "registry.company.com/"
    - "gcr.io/distroless/"
```

**Example -- Requiring image digests (prevent tag mutation):**

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-image-digest
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-digest
    match:
      any:
      - resources:
          kinds:
          - Pod
    validate:
      message: "Images must use a digest (sha256) instead of a mutable tag."
      pattern:
        spec:
          containers:
          - image: "*@sha256:*"
```

> **Exam tip:** Image tags are mutable -- `myapp:v1.0` can point to different images over time. **Image digests** (`myapp@sha256:abc123...`) are immutable and should be preferred in production.

---

### Base Image Selection and Minimal Images

The choice of base image directly impacts the security posture of your containers. Smaller images have fewer packages, which means fewer potential vulnerabilities.

**Base image comparison:**

| Base Image | Size | Packages | CVE Surface | Use Case |
|-----------|------|----------|-------------|----------|
| `ubuntu:22.04` | ~77 MB | ~100+ | High | Development, full tooling needed |
| `alpine:3.19` | ~7 MB | ~15 | Medium | General purpose, small footprint |
| `gcr.io/distroless/static` | ~2 MB | ~0 (static binary only) | Very low | Go, Rust, statically compiled apps |
| `gcr.io/distroless/base` | ~20 MB | Minimal (glibc) | Low | Apps requiring glibc |
| `scratch` | 0 MB | None | Minimal | Statically compiled binaries only |

**Example -- Multi-stage build with distroless:**

```dockerfile
# Build stage
FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/server .

# Runtime stage -- distroless has no shell, no package manager
FROM gcr.io/distroless/static:nonroot
COPY --from=builder /app/server /server
USER 65534:65534
ENTRYPOINT ["/server"]
```

**Example -- Multi-stage build with scratch:**

```dockerfile
# Build stage
FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/server .

# Runtime stage -- scratch is completely empty
FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /app/server /server
USER 65534:65534
ENTRYPOINT ["/server"]
```

**Best practices for minimal images:**

- Use **multi-stage builds** to separate build dependencies from runtime
- Choose **distroless** or **scratch** as the runtime base image
- Remove unnecessary files, caches, and temporary data in build stages
- Pin base image versions with digests, not just tags
- Run as a **non-root user** (set `USER` in Dockerfile)
- Do not install package managers, shells, or debugging tools in production images

---

### Software Bill of Materials (SBOM)

An **SBOM** is a formal, machine-readable inventory of all components, libraries, and dependencies in a software artifact. SBOMs are critical for supply chain security because they enable:

- **Vulnerability tracking** -- when a new CVE is published, SBOMs identify which images are affected
- **License compliance** -- identifying all open-source licenses in use
- **Incident response** -- quickly determining the blast radius of a compromised dependency
- **Regulatory compliance** -- increasingly required by government and industry standards

**SBOM formats:**

| Format | Description |
|--------|-------------|
| **SPDX** | Linux Foundation standard, ISO/IEC 5962:2021 |
| **CycloneDX** | OWASP standard, focused on security use cases |
| **Syft JSON** | Anchore's native format (convertible to SPDX/CycloneDX) |

**Generating SBOMs:**

```bash
# Generate SBOM with Syft (Anchore)
syft registry.example.com/myapp:v1.0 -o spdx-json > sbom.spdx.json

# Generate CycloneDX format
syft registry.example.com/myapp:v1.0 -o cyclonedx-json > sbom.cdx.json

# Generate SBOM with Trivy
trivy image --format spdx-json --output sbom.spdx.json myapp:v1.0

# Attach SBOM to image with cosign
cosign attach sbom --sbom sbom.spdx.json registry.example.com/myapp:v1.0

# Scan an SBOM for vulnerabilities (instead of rescanning the image)
grype sbom:./sbom.spdx.json
trivy sbom sbom.spdx.json
```

**SBOM in the supply chain workflow:**

```
+----------+     +----------+     +-----------+     +----------+
|  Build   |     | Generate |     |  Attach   |     |  Store   |
|  Image   |---->|  SBOM    |---->|  SBOM to  |---->|  in      |
|          |     | (Syft/   |     |  Image    |     | Registry |
|          |     |  Trivy)  |     | (cosign)  |     |          |
+----------+     +----------+     +-----------+     +----------+
                                                          |
                                       +------------------+
                                       |
                                       v
                               +---------------+
                               | Continuous    |
                               | Monitoring    |
                               | (scan SBOM    |
                               |  for new CVEs)|
                               +---------------+
```

> **Exam tip:** SBOMs enable continuous vulnerability monitoring without rescanning images. When a new CVE is published, you can scan existing SBOMs to identify affected images immediately.

---

## Practice Example

**Scenario:** You are building a CI/CD pipeline for a microservices application. The security team requires that all container images are scanned, signed, built from minimal base images, and include SBOMs. Only images from the company registry should be deployable.

**Step 1 -- Dockerfile with minimal base image:**

```dockerfile
FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /payment-service .

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /app/payment-service /payment-service
USER 65534:65534
ENTRYPOINT ["/payment-service"]
```

**Step 2 -- CI/CD pipeline (GitHub Actions excerpt):**

```yaml
name: Build and Secure Image
on:
  push:
    branches: [main]

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write  # Needed for keyless signing
    steps:
    - uses: actions/checkout@v4

    - name: Build image
      run: |
        docker build -t registry.company.com/payment-service:${{ github.sha }} .

    - name: Scan image with Trivy
      uses: aquasecurity/trivy-action@master
      with:
        image-ref: registry.company.com/payment-service:${{ github.sha }}
        format: table
        exit-code: 1
        severity: CRITICAL,HIGH

    - name: Generate SBOM
      run: |
        syft registry.company.com/payment-service:${{ github.sha }} \
          -o spdx-json > sbom.spdx.json

    - name: Push image
      run: |
        docker push registry.company.com/payment-service:${{ github.sha }}

    - name: Sign image (keyless)
      run: |
        cosign sign registry.company.com/payment-service:${{ github.sha }}

    - name: Attach SBOM to image
      run: |
        cosign attach sbom --sbom sbom.spdx.json \
          registry.company.com/payment-service:${{ github.sha }}
```

**Step 3 -- Kubernetes admission policy (enforce signed images from trusted registry):**

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signature
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
  - name: verify-signature
    match:
      any:
      - resources:
          kinds:
          - Pod
    verifyImages:
    - imageReferences:
      - "registry.company.com/*"
      attestors:
      - entries:
        - keyless:
            issuer: "https://token.actions.githubusercontent.com"
            subject: "https://github.com/myorg/*"
```

---

## Key Points to Remember

1. **Image scanning should occur at three points:** build time (in CI/CD), at rest (in the registry), and at deploy time (via admission controllers). A single scan is not sufficient because new CVEs are discovered daily.

2. **cosign (Sigstore) is the standard for image signing in cloud native.** Know the difference between key-based signing (using `cosign.key`) and keyless signing (using OIDC identity from CI/CD systems).

3. **Image tags are mutable; image digests are immutable.** Always reference production images by digest (`image@sha256:...`) to prevent tag mutation attacks where an attacker replaces a tagged image.

4. **Minimal base images (distroless, scratch) reduce attack surface.** Fewer packages mean fewer vulnerabilities. Use multi-stage builds to keep build tools out of production images.

5. **SBOMs (Software Bill of Materials) enable continuous vulnerability monitoring.** Generate SBOMs in SPDX or CycloneDX format during build. Attach them to images with cosign. Scan SBOMs when new CVEs are published.

6. **Admission controllers enforce image policies at deploy time.** Use Kyverno or OPA Gatekeeper to enforce trusted registries, require image digests, and verify image signatures before pods are created.

7. **Trivy and Grype are the primary open-source scanning tools.** Trivy scans images, filesystems, and IaC. Grype focuses on image and SBOM scanning. Both integrate with CI/CD pipelines.

---

## Study Resources

- [Kubernetes Documentation: Images](https://kubernetes.io/docs/concepts/containers/images/)
- [Sigstore / cosign Documentation](https://docs.sigstore.dev/)
- [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- [Grype Documentation](https://github.com/anchore/grype)
- [Syft Documentation](https://github.com/anchore/syft)
- [Distroless Container Images](https://github.com/GoogleContainerTools/distroless)
- [CNCF Software Supply Chain Best Practices](https://github.com/cncf/tag-security/blob/main/community/resources/supply-chain-security/supply-chain-security-paper/CNCF_SSCP_v1.pdf)
- [SPDX Specification](https://spdx.dev/specifications/)
- [CycloneDX Specification](https://cyclonedx.org/specification/overview/)
- [Kyverno - Image Verification](https://kyverno.io/docs/writing-policies/verify-images/)

---

## Hands-On Practice

- [Lab: Image Scanning](../../labs/01-cloud-native-security/lab-02-image-security.md) -- Scan container images with Trivy, analyze results, and integrate scanning into a CI pipeline
- [Lab: Image Signing](../../labs/01-cloud-native-security/lab-02-image-security.md) -- Sign images with cosign, verify signatures, and enforce signed-image policies with admission controllers
- [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Complement image security with network controls to restrict compromised container communication
