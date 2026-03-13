# Lab 5.2: Supply Chain Security

## Objectives

By the end of this lab you will be able to:

- Scan container images for vulnerabilities using Trivy
- Sign container images with cosign and verify signatures
- Generate and inspect Software Bill of Materials (SBOMs)
- Create Kubernetes admission policies that enforce image signature verification

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- `helm` CLI installed (v3.12+)
- `trivy` CLI installed (see installation step below)
- `cosign` CLI installed (see installation step below)

## Estimated Time

**40 minutes**

---

## Part 1: Set Up the Lab Environment

### Step 1 -- Install required tools

```bash
# Install Trivy (macOS)
brew install trivy

# Or on Linux:
# curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Verify Trivy installation
trivy version
```

**Expected output:**

```
Version: 0.55.x
```

```bash
# Install cosign (macOS)
brew install cosign

# Or on Linux:
# curl -sSfL https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64 -o /usr/local/bin/cosign && chmod +x /usr/local/bin/cosign

# Verify cosign installation
cosign version
```

**Expected output:**

```
  ______   ______        _______. __    _______ .__   __.
 /      | /  __  \      /       ||  |  /  _____||  \ |  |
|  ,----'|  |  |  |    |   (----`|  | |  |  __  |   \|  |
|  |     |  |  |  |     \   \    |  | |  | |_ | |  . `  |
|  `----.|  `--'  | .----)   |   |  | |  |__| | |  |\   |
 \______| \______/  |_______/    |__|  \______| |__| \__|
cosign: A tool for Container Signing, Verification and Storage in an OCI registry.
...
GitVersion:    v2.x.x
```

### Step 2 -- Create a kind cluster

```bash
cat <<'EOF' > /tmp/supply-chain-cluster.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: supply-chain-lab
nodes:
  - role: control-plane
  - role: worker
EOF

kind create cluster --config /tmp/supply-chain-cluster.yaml
```

**Expected output:**

```
Creating cluster "supply-chain-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-supply-chain-lab"
```

---

## Part 2: Scan Images with Trivy

Trivy is a comprehensive vulnerability scanner for container images, filesystems, and Kubernetes clusters. It checks for known CVEs in OS packages and application dependencies.

### Exercise 2.1 -- Scan a container image for vulnerabilities

```bash
# Scan the official nginx image
trivy image nginx:1.26-alpine
```

**Expected output (vulnerabilities vary over time):**

```
nginx:1.26-alpine (alpine 3.20.x)
==================================
Total: 5 (UNKNOWN: 0, LOW: 2, MEDIUM: 2, HIGH: 1, CRITICAL: 0)

┌─────────────────┬────────────────┬──────────┬────────┬───────────────────┬───────────────┬──────────────────────────────────────┐
│    Library       │ Vulnerability  │ Severity │ Status │ Installed Version │ Fixed Version │             Title                    │
├─────────────────┼────────────────┼──────────┼────────┼───────────────────┼───────────────┼──────────────────────────────────────┤
│ libcrypto3       │ CVE-2024-XXXXX │ HIGH     │ fixed  │ 3.3.0-r0          │ 3.3.1-r0      │ openssl: ...                         │
│ libssl3          │ CVE-2024-XXXXX │ HIGH     │ fixed  │ 3.3.0-r0          │ 3.3.1-r0      │ openssl: ...                         │
│ ...              │ ...            │ ...      │ ...    │ ...               │ ...           │ ...                                  │
└─────────────────┴────────────────┴──────────┴────────┴───────────────────┴───────────────┴──────────────────────────────────────┘
```

### Exercise 2.2 -- Scan with severity filtering

```bash
# Only show HIGH and CRITICAL vulnerabilities
trivy image --severity HIGH,CRITICAL nginx:1.26-alpine
```

```bash
# Scan and fail if any CRITICAL vulnerability is found (useful in CI/CD)
trivy image --severity CRITICAL --exit-code 1 nginx:1.26-alpine
echo "Exit code: $?"
```

**Expected output (if no CRITICAL vulnerabilities):**

```
...
Total: 0 (CRITICAL: 0)

Exit code: 0
```

### Exercise 2.3 -- Compare vulnerability counts across image variants

```bash
# Scan the full Debian-based nginx image
trivy image --severity HIGH,CRITICAL --quiet nginx:1.26
echo "---"

# Scan the Alpine-based nginx image
trivy image --severity HIGH,CRITICAL --quiet nginx:1.26-alpine
echo "---"

# Scan a distroless image
trivy image --severity HIGH,CRITICAL --quiet gcr.io/distroless/static-debian12:nonroot
```

> Alpine and distroless images typically have far fewer vulnerabilities than full Debian-based images because they have a smaller attack surface.

### Exercise 2.4 -- Scan for misconfigurations in Kubernetes manifests

```bash
# Create a sample Kubernetes manifest with security issues
cat <<'EOF' > /tmp/insecure-deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-app
spec:
  replicas: 1
  selector:
    matchLabels:
      app: insecure
  template:
    metadata:
      labels:
        app: insecure
    spec:
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
          ports:
            - containerPort: 80
EOF

# Scan the manifest for misconfigurations
trivy config /tmp/insecure-deployment.yaml
```

**Expected output:**

```
/tmp/insecure-deployment.yaml (kubernetes)
==========================================
Tests: 18 (SUCCESSES: 8, FAILURES: 10, EXCEPTIONS: 0)
Failures: 10 (UNKNOWN: 0, LOW: 2, MEDIUM: 4, HIGH: 3, CRITICAL: 1)

CRITICAL: Container 'app' of Deployment 'insecure-app' should not set 'securityContext.privileged' to true
...
HIGH: Container 'app' of Deployment 'insecure-app' should not run as root
...
MEDIUM: Container 'app' of Deployment 'insecure-app' should set 'resources.limits'
...
```

### Question 2.1

> Why should you prefer Alpine or distroless base images over full Debian/Ubuntu images for production workloads? What is the tradeoff?

---

## Part 3: Sign Images with Cosign

Image signing provides cryptographic proof that an image was built by a trusted party and has not been tampered with since signing.

### Exercise 3.1 -- Generate a cosign key pair

```bash
# Generate a key pair (this will prompt for a password -- use "lab-password" for this exercise)
COSIGN_PASSWORD=lab-password cosign generate-key-pair
```

**Expected output:**

```
Private key written to cosign.key
Public key written to cosign.pub
```

```bash
# View the public key
cat cosign.pub
```

**Expected output:**

```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
...
-----END PUBLIC KEY-----
```

### Exercise 3.2 -- Build, tag, and sign a test image

For this exercise we will use a local registry within the kind cluster.

```bash
# Start a local registry container
docker run -d --restart=always -p 5001:5000 --name kind-registry registry:2

# Connect the registry to the kind network
docker network connect kind kind-registry 2>/dev/null || true

# Verify the registry is running
curl -s http://localhost:5001/v2/_catalog
```

**Expected output:**

```
{"repositories":[]}
```

```bash
# Build a simple test image
cat <<'EOF' > /tmp/Dockerfile
FROM alpine:3.20
RUN apk add --no-cache curl
COPY <<-SCRIPT /app/start.sh
#!/bin/sh
echo "Hello from signed container"
exec sleep 3600
SCRIPT
RUN chmod +x /app/start.sh
CMD ["/app/start.sh"]
EOF

# Build and push the image to the local registry
docker build -t localhost:5001/test-app:v1.0.0 /tmp/ -f /tmp/Dockerfile
docker push localhost:5001/test-app:v1.0.0
```

**Expected output:**

```
...
v1.0.0: digest: sha256:abc123... size: 1234
```

```bash
# Sign the image with cosign
COSIGN_PASSWORD=lab-password cosign sign --key cosign.key localhost:5001/test-app:v1.0.0 --tlog-upload=false
```

**Expected output:**

```
Pushing signature to: localhost:5001/test-app
```

> Note: `--tlog-upload=false` skips the transparency log upload for this local lab. In production, you should use the Rekor transparency log.

### Exercise 3.3 -- Verify image signatures

```bash
# Verify the signed image using the public key
cosign verify --key cosign.pub localhost:5001/test-app:v1.0.0 --insecure-ignore-tlog=true 2>&1
```

**Expected output:**

```
Verification for localhost:5001/test-app:v1.0.0 --
The following checks were performed on each of these signatures:
  - The cosign claims were validated
  - The signatures were verified against the specified public key

[{"critical":{"identity":{"docker-reference":"localhost:5001/test-app"},"image":{"docker-manifest-digest":"sha256:abc123..."},"type":"cosign container image signature"},"optional":null}]
```

```bash
# Try to verify an unsigned image -- this should FAIL
cosign verify --key cosign.pub nginx:1.26-alpine --insecure-ignore-tlog=true 2>&1
```

**Expected output:**

```
Error: no matching signatures:
...
```

```bash
# Try to verify with a wrong key -- this should FAIL
COSIGN_PASSWORD=wrong-password cosign generate-key-pair --output-key-prefix wrong 2>/dev/null
cosign verify --key wrong.pub localhost:5001/test-app:v1.0.0 --insecure-ignore-tlog=true 2>&1
```

**Expected output:**

```
Error: no matching signatures:
crypto/ecdsa: verification error
```

### Question 3.1

> Explain the difference between keyless signing (using Sigstore's Fulcio and Rekor) and key-based signing. What are the advantages and disadvantages of each approach? In what scenarios would you use one over the other?

---

## Part 4: Generate SBOMs

A Software Bill of Materials (SBOM) is a formal list of all components, libraries, and dependencies in a software artifact. SBOMs help organizations track vulnerabilities and comply with supply chain security requirements.

### Exercise 4.1 -- Generate an SBOM with Trivy

```bash
# Generate an SBOM in CycloneDX format
trivy image --format cyclonedx --output /tmp/sbom-nginx.json nginx:1.26-alpine
```

```bash
# Inspect the SBOM
python3 -m json.tool /tmp/sbom-nginx.json | head -40
```

**Expected output:**

```json
{
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:...",
    "version": 1,
    "metadata": {
        "timestamp": "...",
        "tools": {
            "components": [
                {
                    "type": "application",
                    "group": "aquasecurity",
                    "name": "trivy",
                    "version": "0.55.x"
                }
            ]
        },
        "component": {
            "bom-ref": "...",
            "type": "container",
            "name": "nginx:1.26-alpine",
            ...
        }
    },
    "components": [
        {
            "bom-ref": "...",
            "type": "library",
            "name": "alpine-baselayout",
            "version": "3.6.5-r0",
            ...
        },
        ...
    ]
}
```

### Exercise 4.2 -- Generate an SBOM in SPDX format

```bash
# Generate in SPDX format
trivy image --format spdx-json --output /tmp/sbom-nginx-spdx.json nginx:1.26-alpine

# Inspect the SPDX SBOM
python3 -m json.tool /tmp/sbom-nginx-spdx.json | head -30
```

**Expected output:**

```json
{
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "nginx:1.26-alpine",
    "documentNamespace": "...",
    "creationInfo": {
        "created": "...",
        "creators": [
            "Tool: trivy-0.55.x"
        ]
    },
    "packages": [
        ...
    ]
}
```

### Exercise 4.3 -- Count and analyze SBOM components

```bash
# Count the number of packages in the image
python3 -c "
import json
with open('/tmp/sbom-nginx.json') as f:
    sbom = json.load(f)
components = sbom.get('components', [])
print(f'Total components: {len(components)}')

# Group by type
types = {}
for c in components:
    t = c.get('type', 'unknown')
    types[t] = types.get(t, 0) + 1
for t, count in sorted(types.items()):
    print(f'  {t}: {count}')
"
```

**Expected output:**

```
Total components: 42
  library: 40
  operating-system: 1
  application: 1
```

### Exercise 4.4 -- Scan an SBOM for vulnerabilities

```bash
# You can scan an SBOM directly instead of re-scanning the image
trivy sbom /tmp/sbom-nginx.json
```

**Expected output:**

```
/tmp/sbom-nginx.json (alpine 3.20.x)
=====================================
Total: X (UNKNOWN: 0, LOW: X, MEDIUM: X, HIGH: X, CRITICAL: 0)
...
```

### Question 4.1

> What are the two main SBOM standards (CycloneDX and SPDX)? Compare them. Why are SBOMs important for supply chain security, and how can they help during a zero-day vulnerability disclosure (e.g., a new Log4j-type vulnerability)?

---

## Part 5: Admission Policy Requiring Signed Images

### Exercise 5.1 -- Install Kyverno for image verification

```bash
# Add Kyverno Helm repo
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update

# Install Kyverno
helm install kyverno kyverno/kyverno \
  --namespace kyverno \
  --create-namespace \
  --set admissionController.replicas=1 \
  --set backgroundController.replicas=1 \
  --set cleanupController.replicas=1 \
  --set reportsController.replicas=1
```

```bash
# Wait for Kyverno to be ready
kubectl -n kyverno wait --for=condition=Ready pod -l app.kubernetes.io/component=admission-controller --timeout=120s
```

### Exercise 5.2 -- Create an image verification policy

```bash
# First, store the cosign public key in a ConfigMap
kubectl create configmap cosign-pub-key \
  --from-file=cosign.pub=cosign.pub \
  -n kyverno

# Create a policy that requires image signatures
kubectl apply -f - <<'EOF'
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signature
  annotations:
    policies.kyverno.io/title: Verify Image Signature
    policies.kyverno.io/description: >-
      Requires that all container images in the signed-apps namespace
      are signed with the organization's cosign key.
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
              namespaces:
                - signed-apps
      verifyImages:
        - imageReferences:
            - "localhost:5001/*"
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
                      -----BEGIN PUBLIC KEY-----
                      <REPLACE_WITH_YOUR_PUBLIC_KEY>
                      -----END PUBLIC KEY-----
EOF
```

> Note: Replace `<REPLACE_WITH_YOUR_PUBLIC_KEY>` with the content of your `cosign.pub` file. You can get it with `cat cosign.pub`.

```bash
# Read the public key and create the policy dynamically
COSIGN_PUB=$(cat cosign.pub)
kubectl apply -f - <<EOF
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signature
  annotations:
    policies.kyverno.io/title: Verify Image Signature
    policies.kyverno.io/description: >-
      Requires that all container images in the signed-apps namespace
      are signed with the organization's cosign key.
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
              namespaces:
                - signed-apps
      verifyImages:
        - imageReferences:
            - "localhost:5001/*"
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
$(echo "$COSIGN_PUB" | sed 's/^/                      /')
EOF
```

### Exercise 5.3 -- Test the image verification policy

```bash
# Create the signed-apps namespace
kubectl create namespace signed-apps
```

```bash
# Test: Deploy the signed image -- should SUCCEED
kubectl -n signed-apps apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: signed-pod
spec:
  containers:
    - name: app
      image: localhost:5001/test-app:v1.0.0
EOF
```

**Expected output:**

```
pod/signed-pod created
```

```bash
# Test: Deploy an unsigned image -- should FAIL
# First, push an unsigned image
docker tag alpine:3.20 localhost:5001/unsigned-app:v1.0.0
docker push localhost:5001/unsigned-app:v1.0.0

kubectl -n signed-apps apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: unsigned-pod
spec:
  containers:
    - name: app
      image: localhost:5001/unsigned-app:v1.0.0
EOF
```

**Expected output:**

```
Error from server: error when creating "STDIN": admission webhook "mutate.kyverno.svc-fail"
denied the request:

resource Pod/signed-apps/unsigned-pod was blocked due to the following policies

verify-image-signature:
  verify-signature: 'failed to verify image localhost:5001/unsigned-app:v1.0.0: no matching
    signatures'
```

### Exercise 5.4 -- Verify policy reports

```bash
# Check policy reports for verification results
kubectl get policyreports -n signed-apps
```

```bash
# Describe the policy report for details
kubectl describe policyreports -n signed-apps
```

### Question 5.1

> In a production environment, you would also want to verify image attestations (e.g., that the image was built by a specific CI/CD pipeline, passed vulnerability scanning, etc.). How does cosign's attestation feature differ from simple image signing? What additional trust guarantees does it provide?

---

## Challenge Exercise

### Build a Secure CI/CD Pipeline

Design and document a secure CI/CD pipeline that implements the following supply chain security controls. While you cannot run a full CI/CD system in a kind cluster, you will simulate each stage.

**Pipeline stages:**

1. **Build** -- Build a container image from a Dockerfile
2. **Scan** -- Scan the image for vulnerabilities (fail on CRITICAL)
3. **SBOM** -- Generate and store an SBOM
4. **Sign** -- Sign the image with cosign
5. **Verify** -- Verify the signature before deployment
6. **Deploy** -- Deploy only if all checks pass

Implement each stage as a shell script and demonstrate the end-to-end flow.

<details>
<summary>Hint</summary>

Structure your pipeline as a sequence of scripts. Use exit codes to gate progression:

```
build.sh -> scan.sh -> sbom.sh -> sign.sh -> verify.sh -> deploy.sh
```

Key considerations:

- Use `trivy image --exit-code 1 --severity CRITICAL` to gate the scan stage
- Store SBOMs as artifacts alongside the image
- Sign both the image and the SBOM
- Use Kyverno's verifyImages policy to enforce signatures at deploy time

</details>

<details>
<summary>Solution</summary>

```bash
# Create the pipeline script
cat <<'PIPELINE' > /tmp/secure-pipeline.sh
#!/bin/bash
set -e

REGISTRY="localhost:5001"
IMAGE_NAME="secure-app"
IMAGE_TAG="v1.0.0"
FULL_IMAGE="${REGISTRY}/${IMAGE_NAME}:${IMAGE_TAG}"

echo "============================================"
echo "  SECURE CI/CD PIPELINE"
echo "============================================"

# Stage 1: Build
echo ""
echo "[STAGE 1/6] BUILD"
echo "-------------------------------------------"
cat <<'DOCKERFILE' > /tmp/secure-app.Dockerfile
FROM alpine:3.20
RUN apk add --no-cache tini && \
    addgroup -g 1000 appgroup && \
    adduser -u 1000 -G appgroup -D appuser
USER appuser
COPY <<-'SCRIPT' /app/start.sh
#!/bin/sh
echo "Secure application running as $(whoami)"
exec sleep 3600
SCRIPT
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["/bin/sh", "/app/start.sh"]
DOCKERFILE

docker build -t "${FULL_IMAGE}" /tmp/ -f /tmp/secure-app.Dockerfile
echo "[OK] Image built: ${FULL_IMAGE}"

# Stage 2: Scan
echo ""
echo "[STAGE 2/6] VULNERABILITY SCAN"
echo "-------------------------------------------"
trivy image --severity CRITICAL --exit-code 1 "${FULL_IMAGE}"
SCAN_EXIT=$?
if [ $SCAN_EXIT -ne 0 ]; then
    echo "[FAIL] Critical vulnerabilities found. Pipeline stopped."
    exit 1
fi
echo "[OK] No critical vulnerabilities found"

# Show full vulnerability report
trivy image --severity HIGH,CRITICAL "${FULL_IMAGE}"

# Stage 3: SBOM Generation
echo ""
echo "[STAGE 3/6] SBOM GENERATION"
echo "-------------------------------------------"
trivy image --format cyclonedx --output "/tmp/sbom-${IMAGE_NAME}-${IMAGE_TAG}.json" "${FULL_IMAGE}"
COMPONENT_COUNT=$(python3 -c "
import json
with open('/tmp/sbom-${IMAGE_NAME}-${IMAGE_TAG}.json') as f:
    print(len(json.load(f).get('components', [])))
")
echo "[OK] SBOM generated with ${COMPONENT_COUNT} components"
echo "     Saved to: /tmp/sbom-${IMAGE_NAME}-${IMAGE_TAG}.json"

# Stage 4: Push and Sign
echo ""
echo "[STAGE 4/6] PUSH AND SIGN"
echo "-------------------------------------------"
docker push "${FULL_IMAGE}"
COSIGN_PASSWORD=lab-password cosign sign --key cosign.key "${FULL_IMAGE}" --tlog-upload=false
echo "[OK] Image pushed and signed"

# Stage 5: Verify
echo ""
echo "[STAGE 5/6] VERIFY SIGNATURE"
echo "-------------------------------------------"
cosign verify --key cosign.pub "${FULL_IMAGE}" --insecure-ignore-tlog=true
echo "[OK] Signature verified"

# Stage 6: Deploy
echo ""
echo "[STAGE 6/6] DEPLOY"
echo "-------------------------------------------"
kubectl -n signed-apps apply -f - <<DEPLOY_EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${IMAGE_NAME}
  labels:
    app: ${IMAGE_NAME}
    version: ${IMAGE_TAG}
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: ${FULL_IMAGE}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests:
          cpu: 50m
          memory: 32Mi
        limits:
          cpu: 100m
          memory: 64Mi
DEPLOY_EOF

# Wait for the pod
kubectl -n signed-apps wait --for=condition=Ready pod/${IMAGE_NAME} --timeout=60s

echo ""
echo "============================================"
echo "  PIPELINE COMPLETE - ALL STAGES PASSED"
echo "============================================"
echo ""
echo "Artifacts:"
echo "  Image:  ${FULL_IMAGE}"
echo "  SBOM:   /tmp/sbom-${IMAGE_NAME}-${IMAGE_TAG}.json"
echo "  Signed: Yes (cosign)"
echo "  Deployed: signed-apps/${IMAGE_NAME}"
PIPELINE

chmod +x /tmp/secure-pipeline.sh
```

Run the pipeline:

```bash
cd /tmp && bash /tmp/secure-pipeline.sh
```

**Expected output:**

```
============================================
  SECURE CI/CD PIPELINE
============================================

[STAGE 1/6] BUILD
-------------------------------------------
...
[OK] Image built: localhost:5001/secure-app:v1.0.0

[STAGE 2/6] VULNERABILITY SCAN
-------------------------------------------
...
[OK] No critical vulnerabilities found

[STAGE 3/6] SBOM GENERATION
-------------------------------------------
[OK] SBOM generated with 15 components
     Saved to: /tmp/sbom-secure-app-v1.0.0.json

[STAGE 4/6] PUSH AND SIGN
-------------------------------------------
[OK] Image pushed and signed

[STAGE 5/6] VERIFY SIGNATURE
-------------------------------------------
...
[OK] Signature verified

[STAGE 6/6] DEPLOY
-------------------------------------------
pod/secure-app created
pod/secure-app condition met

============================================
  PIPELINE COMPLETE - ALL STAGES PASSED
============================================

Artifacts:
  Image:  localhost:5001/secure-app:v1.0.0
  SBOM:   /tmp/sbom-secure-app-v1.0.0.json
  Signed: Yes (cosign)
  Deployed: signed-apps/secure-app
```

Verify the deployment:

```bash
kubectl -n signed-apps get pods
kubectl -n signed-apps logs secure-app
```

</details>

---

## Cleanup

```bash
# Stop and remove the local registry
docker stop kind-registry && docker rm kind-registry

# Remove generated keys
rm -f cosign.key cosign.pub wrong.key wrong.pub

# Delete the kind cluster
kind delete cluster --name supply-chain-lab
```

**Expected output:**

```
kind-registry
kind-registry
Deleting cluster "supply-chain-lab" ...
Deleted nodes: ["supply-chain-lab-control-plane" "supply-chain-lab-worker"]
```

---

## Summary

In this lab you learned how to:

- **Scan container images with Trivy** to identify vulnerabilities by severity, scan Kubernetes manifests for misconfigurations, and use exit codes to gate CI/CD pipelines
- **Sign images with cosign** by generating key pairs, signing images pushed to a registry, and verifying signatures with the corresponding public key
- **Generate SBOMs** in both CycloneDX and SPDX formats, inspecting their contents and scanning them for vulnerabilities
- **Enforce image signatures** through Kyverno admission policies that verify cosign signatures before allowing pods to be created

Key takeaways for the KCSA exam:

- **Image scanning** should be performed at build time (CI/CD), before deployment (admission control), and continuously (runtime scanning)
- **Image signing** with cosign provides cryptographic proof of image provenance and integrity
- **SBOMs** are essential for supply chain transparency, enabling rapid response to newly discovered vulnerabilities
- **Admission policies** for image verification create a policy enforcement point that ensures only trusted, signed images are deployed to the cluster
- **Defense in depth** requires combining scanning, signing, SBOMs, and admission control into a comprehensive supply chain security strategy
