# Supply Chain Compliance

## Overview

Supply chain compliance addresses the integrity, transparency, and security of every component and process involved in building and deploying software to Kubernetes. This includes verifying the provenance of container images, generating and consuming Software Bills of Materials (SBOMs), meeting regulatory mandates like SLSA and Executive Order 14028, and implementing attestation mechanisms that provide cryptographic proof of build integrity. The KCSA exam tests your understanding of these frameworks and how they apply to Kubernetes environments.

## Key Topics

### Supply Chain Compliance Requirements

Modern software supply chain compliance requires organizations to:

- **Know what is in your software** -- Maintain a complete inventory of all components, libraries, and dependencies in every container image
- **Know where your software came from** -- Verify the provenance of images, base layers, and third-party dependencies
- **Know how your software was built** -- Ensure the build process is tamper-proof and reproducible
- **Know that your software has not been modified** -- Cryptographic signing and verification of artifacts at every stage
- **Demonstrate compliance to auditors** -- Produce machine-readable evidence of all the above

### SLSA Framework (Supply-chain Levels for Software Artifacts)

**SLSA** (pronounced "salsa") is a security framework that defines increasing levels of supply chain integrity. It originated at Google and is now an OpenSSF project.

**SLSA Levels:**

| Level | Name | Requirements |
|-------|------|-------------|
| **SLSA Level 0** | No guarantees | No supply chain security measures |
| **SLSA Level 1** | Documentation of the build process | Build process is defined and produces provenance metadata; provenance is available to consumers |
| **SLSA Level 2** | Tamper resistance of the build service | Build is executed on a hosted build service that generates authenticated provenance; version control is used |
| **SLSA Level 3** | Hardened builds | Build runs on an isolated, ephemeral environment; provenance is non-falsifiable; source is verified |

**SLSA key concepts:**

- **Provenance** -- Metadata describing how an artifact was produced (who built it, what source was used, what build system ran)
- **Build platform** -- The service that executes the build (e.g., GitHub Actions, Tekton Pipelines)
- **Verification** -- Consumers can verify that provenance is authentic and meets the expected SLSA level
- **Hermetic builds** -- Builds that use only declared inputs with no network access during build (required at Level 3)

**SLSA in Kubernetes context:**

- Container images should be built on CI/CD platforms that produce SLSA provenance
- Image provenance is verified at admission time before pods are scheduled
- Kubernetes admission webhooks (e.g., Sigstore policy-controller) can enforce minimum SLSA levels

### SBOM Requirements and Standards

A **Software Bill of Materials (SBOM)** is a formal inventory of all components, libraries, and dependencies in a piece of software.

**SBOM Standards:**

**SPDX (Software Package Data Exchange)**

- ISO/IEC 5962:2021 international standard
- Created by the Linux Foundation
- Supports multiple formats: JSON, RDF/XML, tag-value, YAML
- Includes license information alongside component data
- Fields: package name, version, supplier, download location, checksum, license

**CycloneDX**

- OWASP standard specifically designed for software security
- Native support for vulnerability tracking, services, and dependency graphs
- Supports JSON and XML formats
- Optimized for security use cases: vulnerability disclosure, license compliance, component analysis
- Includes fields for known vulnerabilities and risk ratings

**Key SBOM elements:**

- **Component inventory**: Every package, library, and module with version numbers
- **Dependency relationships**: Direct and transitive dependencies mapped
- **License information**: License type for each component
- **Integrity hashes**: Cryptographic checksums for each component
- **Supplier information**: Who produced or published each component

**SBOM generation for container images:**

```bash
# Generate SBOM using Trivy in CycloneDX format
trivy image --format cyclonedx --output sbom.cdx.json myregistry.io/myapp:v1.0.0

# Generate SBOM using Trivy in SPDX format
trivy image --format spdx-json --output sbom.spdx.json myregistry.io/myapp:v1.0.0

# Generate SBOM using Syft (Anchore) in CycloneDX format
syft myregistry.io/myapp:v1.0.0 -o cyclonedx-json > sbom.cdx.json

# Generate SBOM using Syft in SPDX format
syft myregistry.io/myapp:v1.0.0 -o spdx-json > sbom.spdx.json
```

### Provenance Verification

**Provenance** answers the question: "Where did this artifact come from and how was it built?"

- **Build provenance** records:
  - Source repository and commit hash
  - Build platform and builder identity
  - Build commands and parameters
  - Input materials (base images, dependencies)
  - Output digests (SHA256 of produced artifacts)
  - Timestamps

- **Verifying provenance in Kubernetes:**
  - Use **cosign** to verify image signatures and attestations
  - Use **Sigstore policy-controller** as an admission webhook to enforce provenance requirements
  - Use **Kyverno** with image verification rules to check signatures and attestations

```bash
# Sign a container image with cosign
cosign sign --key cosign.key myregistry.io/myapp:v1.0.0

# Verify a container image signature
cosign verify --key cosign.pub myregistry.io/myapp:v1.0.0

# Attach an SBOM attestation to an image
cosign attest --key cosign.key --predicate sbom.cdx.json \
  --type cyclonedx myregistry.io/myapp:v1.0.0

# Verify the attestation
cosign verify-attestation --key cosign.pub \
  --type cyclonedx myregistry.io/myapp:v1.0.0
```

### Attestation (in-toto)

**in-toto** is a framework for securing the integrity of the entire software supply chain. It provides cryptographic attestation for each step in a pipeline.

**Key concepts:**

- **Layout** -- Defines the expected steps in the supply chain, who is authorized to perform each step, and what artifacts are expected as inputs and outputs
- **Link metadata** -- Signed evidence that a specific step was performed by an authorized party, recording materials (inputs) and products (outputs)
- **Functionaries** -- Authorized parties (people or automated systems) that perform steps and sign link metadata
- **Inspection** -- Client-side verification that all steps were performed correctly according to the layout

**in-toto workflow:**

1. **Project owner** defines the layout (expected steps and their authorized functionaries)
2. **Functionaries** (CI/CD systems) execute each step and produce signed link metadata
3. **Verifier** (admission webhook or client) checks that all steps were completed by authorized functionaries and artifacts were not tampered with between steps

**in-toto in Kubernetes:**

- **Tekton Chains** generates in-toto attestations for Tekton pipeline runs
- **Sigstore policy-controller** can verify in-toto attestations at admission time
- In-toto attestations can be stored as OCI artifacts alongside container images

```json
{
  "_type": "https://in-toto.io/Statement/v0.1",
  "predicateType": "https://slsa.dev/provenance/v0.2",
  "subject": [{
    "name": "myregistry.io/myapp",
    "digest": {
      "sha256": "abc123def456..."
    }
  }],
  "predicate": {
    "builder": {
      "id": "https://github.com/my-org/my-repo/actions/runs/12345"
    },
    "buildType": "https://github.com/slsa-framework/slsa-github-generator",
    "invocation": {
      "configSource": {
        "uri": "git+https://github.com/my-org/my-repo@refs/heads/main",
        "digest": { "sha1": "abc123..." },
        "entryPoint": ".github/workflows/build.yml"
      }
    },
    "materials": [{
      "uri": "git+https://github.com/my-org/my-repo@refs/heads/main",
      "digest": { "sha1": "abc123..." }
    }]
  }
}
```

### Software Composition Analysis (SCA)

**SCA** tools analyze application dependencies to identify:

- **Known vulnerabilities** (CVEs) in third-party libraries
- **License compliance** issues (GPL, LGPL, proprietary license mixing)
- **Outdated dependencies** that may have unpatched vulnerabilities
- **Malicious packages** (typosquatting, dependency confusion)

**SCA tools for Kubernetes workloads:**

| Tool | Description |
|------|-------------|
| **Trivy** | Scans container images, filesystems, git repos for vulnerabilities and misconfigurations |
| **Grype** | Vulnerability scanner for container images and filesystems (by Anchore) |
| **Snyk Container** | Commercial SCA tool with container image scanning |
| **Dependabot** | GitHub-native dependency update and vulnerability alerting |
| **OWASP Dependency-Check** | Open-source SCA tool for identifying known CVEs |

**Integrating SCA into Kubernetes pipelines:**

```yaml
# Tekton Task for vulnerability scanning before deployment
apiVersion: tekton.dev/v1
kind: Task
metadata:
  name: trivy-image-scan
spec:
  params:
    - name: IMAGE
      type: string
    - name: SEVERITY_THRESHOLD
      type: string
      default: "CRITICAL,HIGH"
  steps:
    - name: scan
      image: aquasec/trivy:latest
      args:
        - image
        - --exit-code
        - "1"
        - --severity
        - $(params.SEVERITY_THRESHOLD)
        - --format
        - json
        - --output
        - /workspace/scan-results.json
        - $(params.IMAGE)
```

### Vulnerability Disclosure Processes

Organizations must have processes for handling vulnerabilities found in their supply chain:

- **Receiving disclosures**: Maintain a security contact (e.g., `security@company.com`, `SECURITY.md` in repos)
- **Triage and assessment**: Evaluate severity using CVSS, determine affected workloads in the cluster
- **Remediation**: Patch, update, or remove affected components; rebuild and redeploy container images
- **Notification**: Inform downstream consumers if your images are affected
- **Coordinated disclosure**: Follow responsible disclosure timelines (typically 90 days)

**Kubernetes project vulnerability process:**

- Kubernetes has a dedicated **Product Security Committee (PSC)**
- Vulnerabilities are reported to `security@kubernetes.io`
- CVEs are assigned and patches are developed under embargo
- Security advisories are published with each patch release

### Regulatory Requirements: Executive Order 14028

**U.S. Executive Order 14028** ("Improving the Nation's Cybersecurity", May 2021) mandates:

- **SBOM requirements**: Software vendors selling to the U.S. federal government must provide SBOMs
- **Supply chain security standards**: Adherence to NIST guidance on secure software development (NIST SSDF)
- **Software provenance**: Ability to trace software components back to their origins
- **Vulnerability disclosure**: Vendors must have vulnerability disclosure programs
- **Zero Trust Architecture**: Implementation of zero trust principles in software supply chain

**Impact on Kubernetes environments:**

- All container images deployed in federal environments must have accompanying SBOMs
- Build pipelines must produce verifiable provenance metadata
- Organizations must implement automated vulnerability scanning
- Software must be developed following NIST Secure Software Development Framework (SSDF) practices
- Supply chain security must be demonstrable during audits

### Supply Chain Security Best Practices for Kubernetes

1. **Image provenance and signing**:
   - Sign all container images using **cosign** (Sigstore)
   - Use **keyless signing** with Fulcio for identity-based signatures
   - Store signatures and attestations in an OCI registry alongside images
   - Enforce signature verification at admission time

2. **Registry security**:
   - Use private registries with authentication
   - Enable **image vulnerability scanning** in the registry (Harbor, ACR, ECR, GCR)
   - Implement **image promotion policies** (dev -> staging -> production)
   - Use **immutable tags** or digest-based references (`image@sha256:...`)

3. **Build pipeline security**:
   - Use **ephemeral, isolated build environments** (no persistent build servers)
   - Pin all build dependencies to specific versions and hashes
   - Generate **SBOMs** during the build process
   - Produce **SLSA provenance** metadata
   - Scan images immediately after build, before push to registry

4. **Admission control**:
   - Deploy admission webhooks that verify image signatures
   - Enforce that only images from trusted registries are allowed
   - Require minimum SLSA level for production namespaces
   - Block images with critical/high CVEs

5. **Continuous monitoring**:
   - Rescan running images for newly discovered CVEs
   - Monitor SBOM databases for newly published vulnerabilities affecting deployed components
   - Automate redeployment when patched images are available

## Practice Example

**Scenario**: Implement a supply chain compliance pipeline for a Kubernetes application. The pipeline must generate an SBOM, sign the image, attach provenance, and enforce verification at admission time.

**Step 1: Build and sign the container image**

```bash
# Build the image
docker build -t myregistry.io/payment-service:v2.1.0 .

# Push the image
docker push myregistry.io/payment-service:v2.1.0

# Sign the image with cosign (keyless mode using Fulcio/Rekor)
cosign sign myregistry.io/payment-service:v2.1.0

# Generate SBOM
trivy image --format cyclonedx --output payment-sbom.cdx.json \
  myregistry.io/payment-service:v2.1.0

# Attach SBOM as an attestation
cosign attest --predicate payment-sbom.cdx.json \
  --type cyclonedx myregistry.io/payment-service:v2.1.0
```

**Step 2: Enforce signature verification with Kyverno**

```yaml
# kyverno-verify-images.yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signatures
  annotations:
    policies.kyverno.io/title: Verify Image Signatures
    policies.kyverno.io/category: Supply Chain Security
    policies.kyverno.io/description: >-
      Ensures all container images are signed using cosign
      and originate from the trusted registry.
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
            - "myregistry.io/*"
          attestors:
            - count: 1
              entries:
                - keyless:
                    subject: "build-pipeline@my-org.iam.gserviceaccount.com"
                    issuer: "https://accounts.google.com"
                    rekor:
                      url: https://rekor.sigstore.dev
```

**Step 3: Enforce SBOM attestation verification**

```yaml
# kyverno-require-sbom.yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-sbom-attestation
  annotations:
    policies.kyverno.io/title: Require SBOM Attestation
    policies.kyverno.io/category: Supply Chain Security
spec:
  validationFailureAction: Enforce
  rules:
    - name: check-sbom
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - imageReferences:
            - "myregistry.io/*"
          attestations:
            - type: https://cyclonedx.org/bom
              attestors:
                - count: 1
                  entries:
                    - keyless:
                        subject: "build-pipeline@my-org.iam.gserviceaccount.com"
                        issuer: "https://accounts.google.com"
              conditions:
                - all:
                    - key: "{{ components[].name }}"
                      operator: NotEquals
                      value: ""
```

**Step 4: Verify compliance locally**

```bash
# Verify the image signature
cosign verify myregistry.io/payment-service:v2.1.0

# Verify the SBOM attestation
cosign verify-attestation --type cyclonedx \
  myregistry.io/payment-service:v2.1.0

# Scan for vulnerabilities using the SBOM
trivy sbom payment-sbom.cdx.json --severity CRITICAL,HIGH
```

## Key Points to Remember

1. **SLSA** defines four levels (0-3) of supply chain integrity, progressing from no guarantees to hardened builds with non-falsifiable provenance -- know what each level requires and that Level 3 mandates isolated, ephemeral build environments.

2. **SBOMs** come in two major standards: **SPDX** (Linux Foundation / ISO standard) and **CycloneDX** (OWASP) -- both provide component inventories but CycloneDX is optimized for security use cases while SPDX emphasizes license compliance.

3. **Cosign** (part of Sigstore) is the primary tool for signing container images and attaching attestations (SBOMs, provenance) -- it supports both key-based and keyless (identity-based via Fulcio) signing.

4. **in-toto** provides end-to-end supply chain integrity by attesting each step in the pipeline with signed metadata -- it verifies that all expected steps were performed by authorized parties and artifacts were not tampered with.

5. **Executive Order 14028** mandates SBOMs, provenance tracking, and vulnerability disclosure for software sold to the U.S. federal government -- this has driven industry-wide adoption of supply chain security practices.

6. **Kubernetes admission webhooks** (Sigstore policy-controller, Kyverno `verifyImages`) enforce supply chain compliance at deploy time by verifying image signatures, checking attestations, and blocking unsigned or non-compliant images.

7. **Digest-based image references** (`image@sha256:...`) should always be used instead of mutable tags (`:latest`, `:v1`) because digests are immutable and cryptographically tied to specific image content.

## Study Resources

- [SLSA Framework](https://slsa.dev/)
- [SPDX Specification](https://spdx.dev/specifications/)
- [CycloneDX Specification](https://cyclonedx.org/specification/overview/)
- [Sigstore / Cosign Documentation](https://docs.sigstore.dev/)
- [in-toto Framework](https://in-toto.io/)
- [Kubernetes Image Verification with Kyverno](https://kyverno.io/docs/writing-policies/verify-images/)
- [NIST SSDF (Secure Software Development Framework)](https://csrc.nist.gov/Projects/ssdf)
- [Executive Order 14028 - NIST](https://www.nist.gov/itl/executive-order-14028-improving-nations-cybersecurity)
- [Trivy Documentation](https://aquasecurity.github.io/trivy/)
- [Syft Documentation](https://github.com/anchore/syft)

## Hands-On Practice

Complete the practical exercises in the labs directory:

- [Labs: Compliance and Security Frameworks](../../labs/06-compliance-and-security-frameworks/)
