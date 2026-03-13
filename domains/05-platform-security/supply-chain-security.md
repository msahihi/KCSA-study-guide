# Supply Chain Security

[Back to Domain 5: Platform Security](README.md)

## Overview

Software supply chain security in Kubernetes ensures the integrity, provenance, and trustworthiness of every artifact that runs in a cluster -- from base images and application code to third-party dependencies and build tools. A compromised supply chain can inject malicious code long before a container reaches production, making this one of the most critical areas in platform security. The KCSA exam expects you to understand frameworks like SLSA, tools like cosign and Sigstore, and concepts like SBOMs and attestations that together form a chain of trust from source to deployment.

## Key Topics

### Software Supply Chain Threats

The software supply chain encompasses every step from writing code to deploying it in production. Common attack vectors include:

- **Compromised dependencies**: Malicious packages introduced via package managers (e.g., npm, PyPI, Go modules)
- **Tampered build pipelines**: Attackers modifying CI/CD pipelines to inject malicious code during the build process
- **Unsigned or unverified images**: Running container images without verifying their origin or integrity
- **Compromised base images**: Using base images that contain known vulnerabilities or backdoors
- **Registry poisoning**: Pushing malicious images to registries that masquerade as legitimate ones

### SLSA Framework (Supply-chain Levels for Software Artifacts)

**SLSA** (pronounced "salsa") is a security framework that provides a checklist of standards and controls to prevent tampering, improve integrity, and secure packages and infrastructure. It defines four levels of increasing assurance:

| Level | Name | Requirements |
|-------|------|-------------|
| **SLSA 1** | Build provenance exists | Documentation of the build process; provenance is generated |
| **SLSA 2** | Hosted build platform | Build runs on a hosted service; provenance is authenticated |
| **SLSA 3** | Hardened builds | Source and build platforms meet specific security standards; provenance is non-falsifiable |
| **SLSA 4** | Two-person review | All changes require two-person review; hermetic and reproducible builds |

Key SLSA concepts:

- **Provenance**: Metadata about how an artifact was built, including source repo, build platform, and build instructions
- **Attestation**: A signed statement about an artifact's properties (e.g., "this image was built from this source at this commit")
- **Build platform requirements**: The build environment must be isolated and tamper-resistant

### Provenance and Attestation

**Provenance** describes the origin and build history of an artifact. **Attestations** are cryptographically signed statements about artifacts.

```bash
# Generate SLSA provenance using slsa-verifier
# Verify provenance of a container image
slsa-verifier verify-image ghcr.io/my-org/my-app:v1.0.0 \
  --source-uri github.com/my-org/my-app \
  --source-tag v1.0.0

# View attestation attached to an image using cosign
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-identity "https://github.com/my-org/my-app/.github/workflows/build.yml@refs/tags/v1.0.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/my-org/my-app:v1.0.0
```

### Build Pipeline Security

Securing CI/CD pipelines is essential to supply chain integrity:

- **Pin dependencies**: Use exact versions and cryptographic hashes for all dependencies
- **Isolated build environments**: Each build runs in an ephemeral, isolated environment
- **Least privilege for CI/CD**: Build service accounts should have minimum required permissions
- **Signed commits**: Require GPG-signed commits to verify author identity
- **Immutable build logs**: Audit logs for build processes should be tamper-proof

```yaml
# Example: GitHub Actions workflow with supply chain security best practices
name: Secure Build
on:
  push:
    tags: ['v*']

permissions:
  contents: read
  packages: write
  id-token: write  # Required for OIDC-based signing

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Build container image
        run: |
          docker build -t ghcr.io/my-org/my-app:${{ github.ref_name }} \
            --label "org.opencontainers.image.source=${{ github.server_url }}/${{ github.repository }}" \
            --label "org.opencontainers.image.revision=${{ github.sha }}" .

      - name: Sign the image with cosign (keyless)
        uses: sigstore/cosign-installer@v3
      - run: |
          cosign sign --yes ghcr.io/my-org/my-app:${{ github.ref_name }}

      - name: Generate and attach SBOM
        run: |
          syft ghcr.io/my-org/my-app:${{ github.ref_name }} -o spdx-json > sbom.spdx.json
          cosign attach sbom --sbom sbom.spdx.json ghcr.io/my-org/my-app:${{ github.ref_name }}
```

### Dependency Management

- **Lock files**: Always commit lock files (`package-lock.json`, `go.sum`, `Pipfile.lock`) to ensure reproducible builds
- **Dependency scanning**: Use tools like `dependabot`, `Snyk`, or `Grype` to scan for known vulnerabilities
- **Vendoring**: Vendor dependencies locally to reduce reliance on external package registries
- **Minimal base images**: Use distroless or scratch-based images to minimize the attack surface

```bash
# Scan a Go project's dependencies for vulnerabilities
grype dir:/path/to/project

# Scan a container image's dependencies
grype ghcr.io/my-org/my-app:v1.0.0

# List all dependencies in an image
syft ghcr.io/my-org/my-app:v1.0.0
```

### Signing Artifacts with Cosign and Sigstore

**Sigstore** is an open-source project that provides free, transparent signing and verification of software artifacts. **Cosign** is the Sigstore tool for signing container images.

```bash
# Install cosign
go install github.com/sigstore/cosign/v2/cmd/cosign@latest

# Generate a key pair (key-based signing)
cosign generate-key-pair

# Sign a container image with a key
cosign sign --key cosign.key ghcr.io/my-org/my-app:v1.0.0

# Verify a signed image
cosign verify --key cosign.pub ghcr.io/my-org/my-app:v1.0.0

# Keyless signing (uses OIDC identity from an identity provider)
# This is the preferred approach for CI/CD pipelines
cosign sign --yes ghcr.io/my-org/my-app:v1.0.0

# Verify keyless signature
cosign verify \
  --certificate-identity "user@example.com" \
  --certificate-oidc-issuer "https://accounts.google.com" \
  ghcr.io/my-org/my-app:v1.0.0
```

Two signing modes:

- **Key-based signing**: Uses a private/public key pair; the signer manages the keys
- **Keyless signing**: Uses short-lived certificates from Sigstore's Fulcio CA, tied to an OIDC identity; no long-lived keys to manage

### SBOM Generation and Consumption

A **Software Bill of Materials (SBOM)** is a comprehensive inventory of all components, libraries, and dependencies in a piece of software. SBOMs are critical for vulnerability management and compliance.

```bash
# Generate SBOM in SPDX format using syft
syft ghcr.io/my-org/my-app:v1.0.0 -o spdx-json > sbom.spdx.json

# Generate SBOM in CycloneDX format
syft ghcr.io/my-org/my-app:v1.0.0 -o cyclonedx-json > sbom.cdx.json

# Attach SBOM to a container image using cosign
cosign attach sbom --sbom sbom.spdx.json ghcr.io/my-org/my-app:v1.0.0

# Scan an SBOM for vulnerabilities
grype sbom:sbom.spdx.json
```

Common SBOM formats:

- **SPDX** (Software Package Data Exchange): Linux Foundation standard, ISO/IEC 5962:2021
- **CycloneDX**: OWASP standard, designed for security use cases
- **SWID** (Software Identification): ISO/IEC 19770-2 standard

### in-toto Framework

**in-toto** is a framework that provides end-to-end integrity protection for the software supply chain. It defines a **layout** that specifies the steps of a supply chain and the **functionaries** (people or automation) authorized to carry out each step.

Key concepts:

- **Layout**: Defines the expected supply chain steps, who can perform them, and what inspections to run
- **Link metadata**: Evidence that a specific step was carried out, signed by the authorized functionary
- **Inspections**: Automated checks run at verification time to validate the supply chain
- **Functionaries**: Entities authorized to perform specific steps (identified by their public keys)

```bash
# Create an in-toto layout (simplified conceptual example)
in-toto-run --step-name build \
  --products container-image.tar \
  --signing-key build-key \
  -- docker build -t my-app:v1.0.0 .

# Verify the supply chain
in-toto-verify --layout layout.json \
  --layout-key layout-key.pub
```

## Practice Example

**Scenario**: Your organization wants to implement a secure supply chain for a Kubernetes-deployed application. You need to sign images, generate SBOMs, and enforce signature verification at admission time.

### Step 1: Sign the container image

```bash
# Build and push the image
docker build -t registry.example.com/payments-service:v2.1.0 .
docker push registry.example.com/payments-service:v2.1.0

# Sign with cosign (keyless, using CI identity)
cosign sign --yes registry.example.com/payments-service:v2.1.0

# Generate and attach SBOM
syft registry.example.com/payments-service:v2.1.0 -o spdx-json > sbom.json
cosign attach sbom --sbom sbom.json registry.example.com/payments-service:v2.1.0

# Attest the SBOM (signed attestation)
cosign attest --predicate sbom.json \
  --type spdxjson \
  --yes \
  registry.example.com/payments-service:v2.1.0
```

### Step 2: Enforce signature verification with Kyverno

```yaml
# kyverno-verify-images-policy.yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signatures
spec:
  validationFailureAction: Enforce
  background: false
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
                - keyless:
                    subject: "https://github.com/my-org/*"
                    issuer: "https://token.actions.githubusercontent.com"
                    rekor:
                      url: https://rekor.sigstore.dev
          attestations:
            - type: https://spdx.dev/Document
              conditions:
                - all:
                    - key: "{{ creationInfo.created }}"
                      operator: NotEquals
                      value: ""
```

### Step 3: Verify the supply chain locally

```bash
# Verify the image signature
cosign verify \
  --certificate-identity-regexp "https://github.com/my-org/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  registry.example.com/payments-service:v2.1.0

# Verify the SBOM attestation
cosign verify-attestation \
  --type spdxjson \
  --certificate-identity-regexp "https://github.com/my-org/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  registry.example.com/payments-service:v2.1.0

# Scan the SBOM for vulnerabilities
cosign download attestation registry.example.com/payments-service:v2.1.0 \
  | jq -r '.payload' | base64 -d | jq '.predicate' > downloaded-sbom.json
grype sbom:downloaded-sbom.json
```

## Key Points to Remember

- **SLSA defines four levels** of supply chain maturity, from basic provenance (Level 1) to hermetic, reproducible builds with two-person review (Level 4).
- **Cosign** is the primary tool for signing container images; **keyless signing** using OIDC identities is the preferred approach for CI/CD pipelines because it eliminates key management overhead.
- **SBOMs** (in SPDX or CycloneDX format) provide a complete inventory of software components and are essential for vulnerability management and regulatory compliance.
- **Provenance** tells you where and how an artifact was built; **attestations** are cryptographically signed statements that can be attached to images and verified at deployment time.
- **in-toto** provides end-to-end supply chain integrity by defining a layout of expected steps and verifying that each step was performed by an authorized functionary.
- **Admission controllers** (like Kyverno or OPA Gatekeeper with Sigstore integration) can enforce signature and attestation verification before pods are created, closing the loop on supply chain security.
- **Pinning dependencies** by digest (not tag) and using minimal base images are fundamental practices that reduce supply chain risk in Kubernetes environments.

## Study Resources

- [SLSA Framework Official Site](https://slsa.dev/)
- [Sigstore Documentation](https://docs.sigstore.dev/)
- [Cosign Documentation](https://docs.sigstore.dev/)
- [in-toto Framework](https://in-toto.io/)
- [SPDX Specification](https://spdx.dev/)
- [CycloneDX Specification](https://cyclonedx.org/)
- [Kubernetes Security Best Practices](https://kubernetes.io/docs/concepts/security/)
- [CNCF Software Supply Chain Best Practices](https://project.linuxfoundation.org/hubfs/CNCF_SSCP_v1.pdf)

## Hands-On Practice

Practice exercises for supply chain security are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
