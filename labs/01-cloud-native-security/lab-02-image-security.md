# Lab 02: Container Image Security

## Objectives

By the end of this lab, you will be able to:

- Scan container images for known vulnerabilities using Trivy
- Identify and interpret CVE severity levels
- Build minimal container images using multi-stage builds and distroless base images
- Compare vulnerability counts and image sizes across different build strategies
- Create an image scanning policy for a CI/CD pipeline

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- `trivy` CLI installed (v0.50.x or later)
- Basic understanding of Dockerfiles

## Estimated Time

45 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster

```bash
# Create a kind cluster for this lab
kind create cluster --name image-security-lab --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "image-security-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
Set kubectl context to "kind-image-security-lab"
You can now use your cluster with:

kubectl cluster-info --context kind-image-security-lab

Have a nice day! 👋
```

### Exercise 1.2: Create a Working Directory

```bash
mkdir -p /tmp/image-security-lab
cd /tmp/image-security-lab
```

---

## Part 2: Scanning Vulnerable Images

### Exercise 2.1: Scan a Known-Vulnerable Image

Pull and scan an older image that is known to contain many vulnerabilities.

```bash
# Scan an older Debian-based nginx image
trivy image --severity HIGH,CRITICAL nginx:1.21.0
```

**Expected Output (abbreviated):**

```
nginx:1.21.0 (debian 10.10)
==============================================
Total: 85 (HIGH: 62, CRITICAL: 23)

┌─────────────────────┬────────────────┬──────────┬───────────────────┬──────────────────┬───────────────────────────────────────┐
│      Library        │ Vulnerability  │ Severity │ Installed Version │  Fixed Version   │                Title                  │
├─────────────────────┼────────────────┼──────────┼───────────────────┼──────────────────┼───────────────────────────────────────┤
│ curl                │ CVE-2021-22945 │ CRITICAL │ 7.64.0-4+deb10u2  │ 7.64.0-4+deb10u3 │ curl: use-after-free and             │
│                     │                │          │                   │                  │ double-free in MQTT sending           │
├─────────────────────┼────────────────┼──────────┼───────────────────┼──────────────────┼───────────────────────────────────────┤
│ libc-bin            │ CVE-2021-33574 │ CRITICAL │ 2.28-10           │                  │ glibc: mq_notify does not handle     │
│                     │                │          │                   │                  │ separately allocated thread attr...   │
├─────────────────────┼────────────────┼──────────┼───────────────────┼──────────────────┼───────────────────────────────────────┤
│ libssl1.1           │ CVE-2021-3711  │ CRITICAL │ 1.1.1d-0+deb10u6  │ 1.1.1d-0+deb10u7 │ openssl: SM2 Decryption Buffer       │
│                     │                │          │                   │                  │ Overflow                             │
└─────────────────────┴────────────────┴──────────┴───────────────────┴──────────────────┴───────────────────────────────────────┘
```

### Exercise 2.2: Generate a JSON Report

```bash
# Generate a detailed JSON report
trivy image --format json --output /tmp/image-security-lab/nginx-1.21-report.json nginx:1.21.0

# Count vulnerabilities by severity
echo "=== Vulnerability Summary ==="
echo -n "CRITICAL: "
cat /tmp/image-security-lab/nginx-1.21-report.json | python3 -c "
import json, sys
data = json.load(sys.stdin)
counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
for result in data.get('Results', []):
    for vuln in result.get('Vulnerabilities', []):
        sev = vuln.get('Severity', 'UNKNOWN')
        if sev in counts:
            counts[sev] += 1
for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
    print(f'{sev}: {counts[sev]}')
"
```

**Expected Output (counts will vary):**

```
=== Vulnerability Summary ===
CRITICAL: 23
HIGH: 62
MEDIUM: 48
LOW: 31
```

### Exercise 2.3: Scan a Specific CVE

```bash
# Search for a specific vulnerability
trivy image --severity CRITICAL nginx:1.21.0 2>/dev/null | grep -A 2 "CVE-2021-3711"
```

**Expected Output:**

```
│ libssl1.1           │ CVE-2021-3711  │ CRITICAL │ 1.1.1d-0+deb10u6  │ 1.1.1d-0+deb10u7 │ openssl: SM2 Decryption Buffer       │
│                     │                │          │                   │                  │ Overflow                             │
```

> **Question:** What is the difference between HIGH and CRITICAL severity? Why does it matter for prioritizing fixes?
>
> *Hint: CVSS scores of 7.0-8.9 are HIGH, 9.0-10.0 are CRITICAL. CRITICAL vulnerabilities are typically remotely exploitable with no user interaction.*

---

## Part 3: Building Minimal Container Images

### Exercise 3.1: Create a Sample Go Application

```bash
# Create a simple Go web server
cat <<'EOF' > /tmp/image-security-lab/main.go
package main

import (
    "fmt"
    "log"
    "net/http"
    "os"
)

func main() {
    http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        hostname, _ := os.Hostname()
        fmt.Fprintf(w, "Hello from %s! Image Security Lab.\n", hostname)
    })

    http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
        w.WriteHeader(http.StatusOK)
        fmt.Fprint(w, "OK")
    })

    log.Println("Starting server on :8080")
    log.Fatal(http.ListenAndServe(":8080", nil))
}
EOF

# Create go.mod
cat <<'EOF' > /tmp/image-security-lab/go.mod
module image-security-lab

go 1.22
EOF
```

### Exercise 3.2: Build a Standard (Unoptimized) Image

```bash
# Create a standard Dockerfile (not optimized)
cat <<'EOF' > /tmp/image-security-lab/Dockerfile.standard
FROM golang:1.22

WORKDIR /app
COPY main.go go.mod ./
RUN go build -o server main.go

EXPOSE 8080
CMD ["./server"]
EOF

# Build the standard image
docker build -t myapp:standard -f /tmp/image-security-lab/Dockerfile.standard /tmp/image-security-lab/
```

**Expected Output:**

```
[+] Building X.Xs (X/X) FINISHED
 => [internal] load build definition from Dockerfile.standard
 => ...
 => => naming to docker.io/library/myapp:standard
```

### Exercise 3.3: Build a Multi-Stage Image

```bash
# Create a multi-stage Dockerfile
cat <<'EOF' > /tmp/image-security-lab/Dockerfile.multistage
# Stage 1: Build
FROM golang:1.22 AS builder

WORKDIR /app
COPY main.go go.mod ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o server main.go

# Stage 2: Runtime (Alpine)
FROM alpine:3.20

RUN addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=builder /app/server /server
USER appuser

EXPOSE 8080
CMD ["/server"]
EOF

# Build the multi-stage image
docker build -t myapp:multistage -f /tmp/image-security-lab/Dockerfile.multistage /tmp/image-security-lab/
```

### Exercise 3.4: Build a Distroless Image

```bash
# Create a distroless Dockerfile
cat <<'EOF' > /tmp/image-security-lab/Dockerfile.distroless
# Stage 1: Build
FROM golang:1.22 AS builder

WORKDIR /app
COPY main.go go.mod ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o server main.go

# Stage 2: Runtime (Distroless)
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /app/server /server

EXPOSE 8080
CMD ["/server"]
EOF

# Build the distroless image
docker build -t myapp:distroless -f /tmp/image-security-lab/Dockerfile.distroless /tmp/image-security-lab/
```

### Exercise 3.5: Build a Scratch Image

```bash
# Create a scratch-based Dockerfile (absolute minimum)
cat <<'EOF' > /tmp/image-security-lab/Dockerfile.scratch
# Stage 1: Build
FROM golang:1.22 AS builder

WORKDIR /app
COPY main.go go.mod ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o server main.go

# Stage 2: Runtime (scratch - empty base)
FROM scratch

COPY --from=builder /app/server /server

EXPOSE 8080
ENTRYPOINT ["/server"]
EOF

# Build the scratch image
docker build -t myapp:scratch -f /tmp/image-security-lab/Dockerfile.scratch /tmp/image-security-lab/
```

---

## Part 4: Comparing Images

### Exercise 4.1: Compare Image Sizes

```bash
# Compare all image sizes
echo "=== Image Size Comparison ==="
echo "-------------------------------------------"
printf "%-25s %s\n" "IMAGE" "SIZE"
echo "-------------------------------------------"
docker images --format '{{.Repository}}:{{.Tag}}\t{{.Size}}' | grep myapp | sort | while read line; do
  image=$(echo "$line" | cut -f1)
  size=$(echo "$line" | cut -f2)
  printf "%-25s %s\n" "$image" "$size"
done
echo "-------------------------------------------"
```

**Expected Output:**

```
=== Image Size Comparison ===
-------------------------------------------
IMAGE                     SIZE
-------------------------------------------
myapp:distroless          8.13MB
myapp:multistage          13.4MB
myapp:scratch             6.45MB
myapp:standard            862MB
-------------------------------------------
```

### Exercise 4.2: Compare Vulnerability Counts

```bash
# Scan each image and compare vulnerabilities
echo "=== Vulnerability Comparison ==="
echo "------------------------------------------------------"
printf "%-25s %-10s %-10s %-10s\n" "IMAGE" "CRITICAL" "HIGH" "TOTAL"
echo "------------------------------------------------------"

for tag in standard multistage distroless scratch; do
  result=$(trivy image --format json --quiet myapp:$tag 2>/dev/null)
  critical=$(echo "$result" | python3 -c "
import json, sys
data = json.load(sys.stdin)
count = 0
for r in data.get('Results', []):
    for v in r.get('Vulnerabilities', []):
        if v.get('Severity') == 'CRITICAL': count += 1
print(count)
" 2>/dev/null || echo "0")
  high=$(echo "$result" | python3 -c "
import json, sys
data = json.load(sys.stdin)
count = 0
for r in data.get('Results', []):
    for v in r.get('Vulnerabilities', []):
        if v.get('Severity') == 'HIGH': count += 1
print(count)
" 2>/dev/null || echo "0")
  total=$(echo "$result" | python3 -c "
import json, sys
data = json.load(sys.stdin)
count = 0
for r in data.get('Results', []):
    count += len(r.get('Vulnerabilities', []))
print(count)
" 2>/dev/null || echo "0")
  printf "%-25s %-10s %-10s %-10s\n" "myapp:$tag" "$critical" "$high" "$total"
done

echo "------------------------------------------------------"
```

**Expected Output (counts will vary):**

```
=== Vulnerability Comparison ===
------------------------------------------------------
IMAGE                     CRITICAL   HIGH       TOTAL
------------------------------------------------------
myapp:standard            5          18         142
myapp:multistage          0          0          2
myapp:distroless          0          0          0
myapp:scratch             0          0          0
------------------------------------------------------
```

> **Question:** Why does the `scratch` image have zero vulnerabilities?
>
> *Hint: What is in the scratch base image? (Nothing -- it is an empty filesystem.)*

### Exercise 4.3: Verify Images Work in Kubernetes

```bash
# Load the multistage image into the kind cluster
kind load docker-image myapp:multistage --name image-security-lab

# Deploy the application
cat <<'EOF' | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  containers:
  - name: app
    image: myapp:multistage
    imagePullPolicy: Never
    ports:
    - containerPort: 8080
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
EOF

# Wait for the pod to be ready
kubectl wait --for=condition=Ready pod/secure-app --timeout=30s

# Test the application
kubectl exec secure-app -- wget -qO- http://localhost:8080
```

**Expected Output:**

```
pod/secure-app condition met
Hello from secure-app! Image Security Lab.
```

---

## Part 5: Image Signing and Trust (Concepts)

### Exercise 5.1: Check Image Digests

```bash
# View the image digest (content-addressable identifier)
docker inspect myapp:multistage --format '{{index .RepoDigests 0}}' 2>/dev/null || \
  docker inspect myapp:multistage --format '{{.Id}}'
```

**Expected Output:**

```
sha256:a1b2c3d4e5f6...  (your hash will differ)
```

### Exercise 5.2: Understand Image Provenance

```bash
# Inspect the image layers to understand what each layer contains
docker history myapp:multistage
```

**Expected Output:**

```
IMAGE          CREATED          CREATED BY                                      SIZE      COMMENT
abc123def456   30 seconds ago   CMD ["/server"]                                 0B        buildkit.dockerfile.v0
<missing>      30 seconds ago   EXPOSE map[8080/tcp:{}]                         0B        buildkit.dockerfile.v0
<missing>      30 seconds ago   USER appuser                                    0B        buildkit.dockerfile.v0
<missing>      30 seconds ago   COPY /app/server /server # buildkit             6.45MB    buildkit.dockerfile.v0
<missing>      30 seconds ago   RUN /bin/sh -c addgroup -S appgroup && ad...    4.84kB    buildkit.dockerfile.v0
<missing>      3 weeks ago      CMD ["/bin/sh"]                                 0B
<missing>      3 weeks ago      ADD alpine-minirootfs-3.20.0-x86_64.tar.gz...  7.38MB
```

### Exercise 5.3: Verify Trivy Can Scan Images Before Admission

```bash
# Simulate a CI/CD gate: fail if CRITICAL vulnerabilities are found
echo "--- Simulating CI/CD Image Scan Gate ---"

trivy image --exit-code 1 --severity CRITICAL myapp:multistage
EXIT_CODE=$?

if [ $EXIT_CODE -eq 0 ]; then
  echo "GATE: PASSED - No CRITICAL vulnerabilities found. Image is approved for deployment."
else
  echo "GATE: FAILED - CRITICAL vulnerabilities found. Image is blocked from deployment."
fi
```

**Expected Output:**

```
--- Simulating CI/CD Image Scan Gate ---
myapp:multistage (alpine 3.20.x)

Total: 0 (CRITICAL: 0)

GATE: PASSED - No CRITICAL vulnerabilities found. Image is approved for deployment.
```

---

## Challenge Exercise

### Create a Complete Image Security Pipeline Script

Build a script that performs a full image security assessment and generates a report.

```bash
cat <<'SCRIPT' > /tmp/image-security-lab/image-gate.sh
#!/bin/bash
# Image Security Gate - CI/CD Pipeline Script

IMAGE="${1:-nginx:latest}"
MAX_CRITICAL=0
MAX_HIGH=5

echo "============================================"
echo "  Image Security Gate"
echo "  Image: $IMAGE"
echo "  Policy: Max CRITICAL=$MAX_CRITICAL, Max HIGH=$MAX_HIGH"
echo "============================================"
echo ""

# Step 1: Scan the image
echo "[1/4] Scanning image for vulnerabilities..."
REPORT=$(trivy image --format json --quiet "$IMAGE" 2>/dev/null)

if [ $? -ne 0 ]; then
  echo "ERROR: Failed to scan image $IMAGE"
  exit 2
fi

# Step 2: Count vulnerabilities
echo "[2/4] Analyzing scan results..."
COUNTS=$(echo "$REPORT" | python3 -c "
import json, sys
data = json.load(sys.stdin)
counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
for result in data.get('Results', []):
    for vuln in result.get('Vulnerabilities', []):
        sev = vuln.get('Severity', 'UNKNOWN')
        if sev in counts:
            counts[sev] += 1
for sev, count in counts.items():
    print(f'{sev}={count}')
")

CRITICAL=$(echo "$COUNTS" | grep CRITICAL | cut -d= -f2)
HIGH=$(echo "$COUNTS" | grep HIGH | cut -d= -f2)
MEDIUM=$(echo "$COUNTS" | grep MEDIUM | cut -d= -f2)
LOW=$(echo "$COUNTS" | grep LOW | cut -d= -f2)

echo ""
echo "  Vulnerability Summary:"
echo "  ----------------------"
echo "  CRITICAL: $CRITICAL"
echo "  HIGH:     $HIGH"
echo "  MEDIUM:   $MEDIUM"
echo "  LOW:      $LOW"
echo ""

# Step 3: Check image metadata
echo "[3/4] Checking image metadata..."
SIZE=$(docker inspect "$IMAGE" --format '{{.Size}}' 2>/dev/null || echo "unknown")
if [ "$SIZE" != "unknown" ]; then
  SIZE_MB=$((SIZE / 1024 / 1024))
  echo "  Image size: ${SIZE_MB}MB"
else
  echo "  Image size: (not available locally)"
fi

USER=$(docker inspect "$IMAGE" --format '{{.Config.User}}' 2>/dev/null || echo "unknown")
echo "  Default user: ${USER:-root (not set)}"
echo ""

# Step 4: Gate decision
echo "[4/4] Evaluating against policy..."
GATE_PASS=true

if [ "$CRITICAL" -gt "$MAX_CRITICAL" ]; then
  echo "  FAIL: CRITICAL vulnerabilities ($CRITICAL) exceed maximum ($MAX_CRITICAL)"
  GATE_PASS=false
fi

if [ "$HIGH" -gt "$MAX_HIGH" ]; then
  echo "  FAIL: HIGH vulnerabilities ($HIGH) exceed maximum ($MAX_HIGH)"
  GATE_PASS=false
fi

if [ "$USER" = "" ] || [ "$USER" = "root" ]; then
  echo "  WARN: Image runs as root by default"
fi

echo ""
echo "============================================"
if [ "$GATE_PASS" = true ]; then
  echo "  RESULT: PASSED - Image approved"
  echo "============================================"
  exit 0
else
  echo "  RESULT: FAILED - Image blocked"
  echo "============================================"
  exit 1
fi
SCRIPT

chmod +x /tmp/image-security-lab/image-gate.sh
```

Now test the script against different images:

```bash
# Test against a secure image (should pass)
bash /tmp/image-security-lab/image-gate.sh myapp:multistage
echo "Exit code: $?"
echo ""

# Test against a vulnerable image (should fail)
bash /tmp/image-security-lab/image-gate.sh nginx:1.21.0
echo "Exit code: $?"
```

**Expected Output (abbreviated):**

```
============================================
  Image Security Gate
  Image: myapp:multistage
  Policy: Max CRITICAL=0, Max HIGH=5
============================================

[1/4] Scanning image for vulnerabilities...
[2/4] Analyzing scan results...

  Vulnerability Summary:
  ----------------------
  CRITICAL: 0
  HIGH:     0
  MEDIUM:   1
  LOW:      1

[3/4] Checking image metadata...
  Image size: 13MB
  Default user: appuser

[4/4] Evaluating against policy...

============================================
  RESULT: PASSED - Image approved
============================================
Exit code: 0

============================================
  Image Security Gate
  Image: nginx:1.21.0
  Policy: Max CRITICAL=0, Max HIGH=5
============================================
...
  RESULT: FAILED - Image blocked
============================================
Exit code: 1
```

**Your task:** Extend the script to also check:

1. Whether the image uses a `latest` tag (should warn)
2. Whether the image has a health check defined

---

## Cleanup

```bash
# Delete Kubernetes resources
kubectl delete pod secure-app --ignore-not-found

# Delete the kind cluster
kind delete cluster --name image-security-lab

# Remove Docker images
docker rmi myapp:standard myapp:multistage myapp:distroless myapp:scratch 2>/dev/null

# Remove temporary files
rm -rf /tmp/image-security-lab
```

---

## Summary

In this lab, you learned how to:

| Topic                     | What You Did                                                        |
|---------------------------|---------------------------------------------------------------------|
| Image Scanning            | Used Trivy to find CVEs in container images                         |
| Severity Assessment       | Generated JSON reports and counted vulnerabilities by severity       |
| Multi-Stage Builds        | Reduced image size from 862MB to 13MB using multi-stage builds      |
| Distroless Images         | Built a distroless image with zero known vulnerabilities            |
| Scratch Images            | Built the smallest possible image with an empty base                |
| CI/CD Gates               | Created a script that blocks vulnerable images from deployment      |

Key takeaways:

- **Smaller images have fewer vulnerabilities** because they contain fewer packages
- **Multi-stage builds** separate the build environment from the runtime, dramatically reducing the attack surface
- **Distroless and scratch images** provide the smallest attack surface but require statically compiled binaries
- **Automated scanning** in CI/CD pipelines prevents vulnerable images from reaching production

---

## Solutions

<details>
<summary>Question: Difference between HIGH and CRITICAL severity</summary>

The Common Vulnerability Scoring System (CVSS) defines severity levels:

| Severity | CVSS Score | Characteristics |
|----------|------------|-----------------|
| CRITICAL | 9.0 - 10.0 | Remotely exploitable, no authentication required, full system compromise |
| HIGH     | 7.0 - 8.9  | Significant impact but may require some conditions to exploit |
| MEDIUM   | 4.0 - 6.9  | Limited impact or requires specific conditions |
| LOW      | 0.1 - 3.9  | Minimal impact, difficult to exploit |

CRITICAL vulnerabilities should be fixed immediately because they can often be exploited remotely with no user interaction, leading to complete system compromise. HIGH vulnerabilities should be fixed in the near term based on your organization's SLA.

</details>

<details>
<summary>Question: Why does scratch have zero vulnerabilities?</summary>

The `scratch` base image is literally an empty filesystem. It contains:

- No operating system
- No package manager
- No shell
- No libraries
- No utilities

Since there is no software in the base image, there are no packages that could have vulnerabilities. The only software in the final image is your compiled binary. This provides the absolute minimum attack surface but comes with trade-offs:

- No shell means you cannot `exec` into the container for debugging
- No package manager means you cannot install debugging tools
- Your binary must be statically compiled (no dynamic library dependencies)
- No CA certificates unless you explicitly copy them in

</details>

<details>
<summary>Challenge: Extended Image Gate Script</summary>

Add these checks to the `image-gate.sh` script:

```bash
# Check for 'latest' tag
TAG=$(echo "$IMAGE" | cut -d: -f2)
if [ "$TAG" = "latest" ] || [ "$TAG" = "$IMAGE" ]; then
  echo "  WARN: Image uses 'latest' tag - use specific version tags for reproducibility"
fi

# Check for HEALTHCHECK
HEALTHCHECK=$(docker inspect "$IMAGE" --format '{{.Config.Healthcheck}}' 2>/dev/null)
if [ -z "$HEALTHCHECK" ] || [ "$HEALTHCHECK" = "<nil>" ]; then
  echo "  WARN: Image has no HEALTHCHECK defined"
fi
```

Using `latest` tags is problematic because:

1. The content behind `latest` changes over time, making builds non-reproducible
2. You cannot tell which version is deployed by looking at the tag
3. Kubernetes may use a cached version instead of pulling the newest one

Health checks are important because:

1. Kubernetes uses them for liveness and readiness probes
2. Docker uses them to monitor container health
3. They provide early detection of application failures

</details>
