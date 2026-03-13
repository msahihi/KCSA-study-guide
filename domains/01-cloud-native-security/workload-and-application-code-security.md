# Workload and Application Code Security

## Overview

Workload and Application Code Security addresses the innermost layer of the 4Cs model -- the **Code** layer. Even when Cloud, Cluster, and Container layers are properly secured, vulnerabilities in application code, insecure dependencies, poor secret management, and lack of testing can expose the entire system to attack. This topic covers secure coding practices in a cloud native context, static and dynamic analysis, dependency management, runtime application security, and how the 12-factor app methodology applies to security.

For the KCSA exam, you need to understand the types of application-level security controls, when to apply them in the development lifecycle, and how they integrate with Kubernetes-native security mechanisms.

## Key Topics

### Application Security in the Cloud Native Context

Cloud native applications differ from traditional applications in ways that impact security:

```
Traditional Application:              Cloud Native Application:
+-----------------------+              +-----------------------+
| Monolithic codebase   |              | Microservices         |
| Single deployment     |              | Independent deploys   |
| Long-lived servers    |              | Ephemeral containers  |
| Manual scaling        |              | Auto-scaling          |
| Static configuration  |              | Dynamic configuration |
| Perimeter security    |              | Zero-trust networking |
+-----------------------+              +-----------------------+
```

**Cloud native security implications:**

- **Larger attack surface** -- more services means more network endpoints, APIs, and inter-service communication paths
- **Dynamic environments** -- services scale up and down; IP addresses change; traditional firewall rules are insufficient
- **Shared dependencies** -- microservices may share base images, libraries, and frameworks, amplifying the impact of a single vulnerability
- **Distributed secrets** -- each service needs credentials, API keys, and certificates
- **Rapid deployment cycles** -- CI/CD pipelines deploy frequently, requiring automated security checks

**Security must shift left** -- integrating into the development process rather than being applied after deployment:

```
+-----------+     +--------+     +--------+     +----------+     +---------+
|   CODE    |     | BUILD  |     |  TEST  |     |  DEPLOY  |     | RUNTIME |
+-----------+     +--------+     +--------+     +----------+     +---------+
| SAST      |     | Image  |     | DAST   |     | Admission|     | Runtime |
| Linting   |     | scan   |     | Pen    |     | control  |     | threat  |
| Secret    |     | SBOM   |     | test   |     | Signature|     | detect  |
| detection |     | Sign   |     |        |     | verify   |     | (Falco) |
+-----------+     +--------+     +--------+     +----------+     +---------+
      ^                                                                |
      |                        FEEDBACK LOOP                           |
      +----------------------------------------------------------------+
```

---

### Secure Coding Practices

Secure coding practices prevent vulnerabilities from being introduced into application code in the first place.

#### Input Validation

**All input from external sources must be validated.** This prevents injection attacks (SQL injection, command injection, XSS) and data corruption.

**Example -- Input validation in a Go Kubernetes controller:**

```go
func validatePodName(name string) error {
    // Kubernetes naming rules: lowercase, alphanumeric, hyphens, max 253 chars
    if len(name) == 0 || len(name) > 253 {
        return fmt.Errorf("pod name must be between 1 and 253 characters")
    }
    matched, _ := regexp.MatchString(`^[a-z0-9][a-z0-9\-]*[a-z0-9]$`, name)
    if !matched {
        return fmt.Errorf("pod name must consist of lowercase alphanumeric characters or hyphens")
    }
    return nil
}
```

#### Secure Communication (TLS/mTLS)

All service-to-service communication in a cloud native environment should be encrypted. **mTLS (mutual TLS)** ensures both sides of a connection authenticate each other.

**Example -- Configuring mTLS with a service mesh (Istio PeerAuthentication):**

```yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: production
spec:
  mtls:
    mode: STRICT
```

**Example -- Application-level TLS in Python:**

```python
import ssl
from flask import Flask

app = Flask(__name__)

@app.route('/api/data')
def get_data():
    return {"status": "secure"}

if __name__ == '__main__':
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
    ssl_context.load_cert_chain('server.crt', 'server.key')
    ssl_context.load_verify_locations('ca.crt')
    ssl_context.verify_mode = ssl.CERT_REQUIRED  # mTLS: require client cert
    app.run(host='0.0.0.0', port=8443, ssl_context=ssl_context)
```

#### Error Handling and Logging

Secure error handling prevents information leakage. Secure logging provides audit trails without exposing sensitive data.

```go
// WRONG: exposes internal details to the client
func handleRequest(w http.ResponseWriter, r *http.Request) {
    result, err := db.Query("SELECT * FROM users WHERE id = " + r.URL.Query().Get("id"))
    if err != nil {
        http.Error(w, fmt.Sprintf("Database error: %v", err), 500)
        return
    }
}

// RIGHT: generic error to client, detailed log internally
func handleRequest(w http.ResponseWriter, r *http.Request) {
    id := r.URL.Query().Get("id")
    if !isValidID(id) {
        http.Error(w, "Invalid request", 400)
        return
    }
    result, err := db.Query("SELECT * FROM users WHERE id = $1", id)
    if err != nil {
        log.Printf("ERROR: database query failed for user %s: %v", id, err)
        http.Error(w, "Internal server error", 500)
        return
    }
}
```

---

### Dependency Management

Modern applications rely heavily on third-party libraries and frameworks. Each dependency is a potential source of vulnerabilities.

**Key practices:**

- **Pin dependency versions** -- use exact versions or lock files, not version ranges
- **Scan dependencies regularly** -- use tools like `npm audit`, `pip-audit`, Snyk, or Dependabot
- **Monitor for new CVEs** -- subscribe to security advisories for your dependencies
- **Minimize dependencies** -- each added library increases your attack surface
- **Use private dependency mirrors** -- cache approved versions internally

**Example -- Scanning dependencies in different ecosystems:**

```bash
# Node.js
npm audit
npm audit --audit-level=high

# Python
pip-audit
pip-audit --requirement requirements.txt

# Go
govulncheck ./...

# Java/Maven
mvn org.owasp:dependency-check-maven:check

# General purpose (Trivy can scan project directories)
trivy fs --scanners vuln .
```

**Example -- Go dependency management with vulnerability checking:**

```bash
# List all dependencies
go list -m all

# Check for known vulnerabilities
govulncheck ./...

# Example output:
# Vulnerability #1: GO-2024-2887
#   A malicious HTTP redirect can cause Reqwest to send credentials
#   Found in: golang.org/x/net@v0.17.0
#   Fixed in: golang.org/x/net@v0.23.0

# Update the vulnerable dependency
go get golang.org/x/net@v0.23.0
go mod tidy
```

**Example -- GitHub Dependabot configuration:**

```yaml
# .github/dependabot.yml
version: 2
updates:
- package-ecosystem: "gomod"
  directory: "/"
  schedule:
    interval: "weekly"
  open-pull-requests-limit: 10
  labels:
  - "dependencies"
  - "security"

- package-ecosystem: "docker"
  directory: "/"
  schedule:
    interval: "weekly"
```

---

### Static Application Security Testing (SAST)

**SAST** analyzes source code without executing it to find security vulnerabilities, coding errors, and anti-patterns. It is applied early in the development lifecycle ("shift left").

**What SAST detects:**

- SQL injection vulnerabilities
- Cross-site scripting (XSS)
- Buffer overflows
- Hardcoded credentials
- Insecure cryptographic usage
- Path traversal vulnerabilities
- Insecure deserialization

**Common SAST tools in cloud native:**

| Tool | Language Support | Use Case |
|------|-----------------|----------|
| **Semgrep** | Python, Go, Java, JS, and more | Pattern-based code analysis |
| **SonarQube** | 25+ languages | Comprehensive code quality and security |
| **CodeQL** | C/C++, Java, Python, JS, Go | GitHub-integrated deep analysis |
| **Bandit** | Python | Python-specific security linting |
| **gosec** | Go | Go-specific security analysis |

**Example -- Running SAST with Semgrep:**

```bash
# Scan a project with Semgrep
semgrep scan --config=auto .

# Scan with specific security rules
semgrep scan --config=p/security-audit .

# Scan for Kubernetes misconfigurations in code
semgrep scan --config=p/kubernetes .

# Example finding:
# src/api/handler.go
# severity: WARNING
# rule: go.lang.security.audit.xss.no-direct-write-to-responsewriter
# message: Detected data flowing from user input to response writer.
#          This could lead to cross-site scripting (XSS).
```

**Example -- Running gosec for Go projects:**

```bash
# Install and run gosec
go install github.com/securego/gosec/v2/cmd/gosec@latest
gosec ./...

# Example output:
# [gosec] 2024/01/15 10:00:00 Results:
# [HIGH] G201: SQL string formatting (Confidence: HIGH)
#   > cmd/api/handlers.go:45:2
#     db.Query("SELECT * FROM users WHERE id = " + userInput)
```

**Integrating SAST into CI/CD:**

```yaml
# GitHub Actions workflow for SAST
name: Security Scan
on: [push, pull_request]
jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4

    - name: Run Semgrep
      uses: returntocorp/semgrep-action@v1
      with:
        config: p/security-audit

    - name: Run gosec
      uses: securego/gosec@master
      with:
        args: ./...
```

---

### Dynamic Application Security Testing (DAST)

**DAST** tests running applications by sending crafted requests and analyzing responses to find vulnerabilities that only manifest at runtime.

**What DAST detects:**

- Authentication and session management flaws
- Server misconfigurations
- Injection vulnerabilities in running APIs
- Insecure HTTP headers
- TLS/SSL configuration issues
- Exposed debugging endpoints

**Key differences between SAST and DAST:**

| Aspect | SAST | DAST |
|--------|------|------|
| **When** | Development/build time | Testing/staging/production |
| **What it tests** | Source code | Running application |
| **Access needed** | Source code access | Network access to application |
| **False positives** | Higher (no runtime context) | Lower (tests actual behavior) |
| **Coverage** | All code paths (static) | Exercised code paths only |
| **Speed** | Fast | Slower (requires running app) |

**Example -- DAST with OWASP ZAP against a Kubernetes service:**

```bash
# Run ZAP baseline scan against a service in the cluster
# (run from within the cluster or port-forward the service)
kubectl port-forward svc/my-api 8080:8080 -n staging &

# Run ZAP baseline scan
docker run --network host -t zaproxy/zap-stable zap-baseline.py \
  -t http://localhost:8080 \
  -r zap-report.html

# Run ZAP full scan (more thorough, takes longer)
docker run --network host -t zaproxy/zap-stable zap-full-scan.py \
  -t http://localhost:8080 \
  -r zap-full-report.html
```

**Example -- API-focused DAST with Nuclei:**

```bash
# Scan a Kubernetes-exposed API
nuclei -u http://my-api.staging.svc.cluster.local:8080 \
  -t cves/ \
  -t misconfiguration/ \
  -severity high,critical
```

> **Exam tip:** SAST and DAST are complementary. SAST finds bugs in code before deployment; DAST finds bugs in running applications. Both should be used in a comprehensive security program.

---

### Runtime Security

**Runtime security** monitors and protects applications while they are running in production. It detects and responds to threats that static analysis cannot catch.

**Kubernetes runtime security tools and techniques:**

- **Falco** -- detects anomalous runtime behavior (unexpected process execution, file access, network connections)
- **Seccomp profiles** -- restrict system calls at the kernel level
- **Read-only filesystems** -- prevent runtime modification of container filesystems
- **Network Policies** -- restrict runtime network communication
- **Security contexts** -- enforce non-root, drop capabilities, prevent privilege escalation

**Example -- Falco rules for application runtime monitoring:**

```yaml
# Detect when an application writes to unexpected directories
- rule: Write to non-writable directory
  desc: Detect writes to directories that should be read-only
  condition: >
    open_write and container and
    not (fd.name startswith /tmp or
         fd.name startswith /var/log or
         fd.name startswith /proc)
  output: >
    Unexpected file write in container
    (user=%user.name command=%proc.cmdline file=%fd.name
     container=%container.name image=%container.image.repository)
  priority: WARNING

# Detect outbound connections to unexpected destinations
- rule: Unexpected outbound connection
  desc: Detect container making connections to non-approved endpoints
  condition: >
    outbound and container and
    not (fd.sip in (approved_ips))
  output: >
    Unexpected outbound connection from container
    (command=%proc.cmdline connection=%fd.name
     container=%container.name image=%container.image.repository)
  priority: NOTICE
```

**Example -- Comprehensive runtime security for a pod:**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: runtime-secure-app
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    fsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    image: registry.company.com/myapp@sha256:abc123def456...
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    volumeMounts:
    - name: tmp
      mountPath: /tmp
    - name: cache
      mountPath: /var/cache
    env:
    - name: DB_PASSWORD
      valueFrom:
        secretKeyRef:
          name: app-secrets
          key: db-password
  volumes:
  - name: tmp
    emptyDir:
      sizeLimit: 100Mi
  - name: cache
    emptyDir:
      sizeLimit: 200Mi
```

---

### Secret Management in Code

**Secrets (passwords, API keys, tokens, certificates) must never be hardcoded in application code or committed to version control.** In Kubernetes, secrets should be injected at runtime.

**Secret management hierarchy (from least to most secure):**

| Method | Security Level | Description |
|--------|---------------|-------------|
| Hardcoded in source code | **Very Low** | Never do this |
| Environment variables (plain) | **Low** | Visible in process table, pod spec |
| Kubernetes Secrets (base64) | **Medium** | Not encrypted by default; enable etcd encryption |
| Kubernetes Secrets + encryption at rest | **Good** | Enable EncryptionConfiguration |
| External secret managers | **Best** | HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager |

**Example -- Using Kubernetes Secrets (environment variable injection):**

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: app-secrets
  namespace: production
type: Opaque
data:
  db-password: cGFzc3dvcmQxMjM=      # base64 encoded
  api-key: YWJjZGVmMTIzNDU2Nzg5MA==  # base64 encoded
---
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
  - name: app
    image: myapp:v1.0
    env:
    - name: DB_PASSWORD
      valueFrom:
        secretKeyRef:
          name: app-secrets
          key: db-password
    - name: API_KEY
      valueFrom:
        secretKeyRef:
          name: app-secrets
          key: api-key
```

**Example -- Using Kubernetes Secrets (volume mount):**

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
  - name: app
    image: myapp:v1.0
    volumeMounts:
    - name: secrets-volume
      mountPath: /etc/secrets
      readOnly: true
  volumes:
  - name: secrets-volume
    secret:
      secretName: app-secrets
      defaultMode: 0400  # Read-only for owner
```

**Example -- External Secrets Operator (fetching from HashiCorp Vault):**

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: app-external-secrets
  namespace: production
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: app-secrets
    creationPolicy: Owner
  data:
  - secretKey: db-password
    remoteRef:
      key: secret/data/production/database
      property: password
  - secretKey: api-key
    remoteRef:
      key: secret/data/production/api
      property: key
```

**Preventing secrets in code (pre-commit scanning):**

```bash
# Use gitleaks to scan for secrets before committing
gitleaks detect --source . --verbose

# Use truffleHog for deep secret scanning
trufflehog filesystem .

# Example gitleaks finding:
# Finding: AWS Access Key
# Secret:  AKIAIOSFODNN7EXAMPLE
# File:    src/config.py
# Line:    15
# Commit:  abc123
```

> **Exam tip:** Kubernetes Secrets are base64-encoded, **not encrypted** by default. You must enable EncryptionConfiguration at the API server level for etcd encryption at rest.

---

### 12-Factor App Security Principles

The **12-Factor App** methodology, originally designed for building cloud-native SaaS applications, has several factors with direct security implications:

| Factor | Security Implication | Best Practice |
|--------|---------------------|---------------|
| **I. Codebase** | Single codebase tracked in version control | No secrets in the codebase; use `.gitignore` for sensitive files |
| **III. Config** | Store config in the environment | Inject secrets via environment variables or mounted volumes, never hardcode |
| **IV. Backing Services** | Treat backing services as attached resources | Use service discovery and short-lived credentials; rotate regularly |
| **V. Build, Release, Run** | Strictly separate build and run stages | Scan at build time (SAST, image scan); sign at release; verify at run |
| **VI. Processes** | Execute the app as stateless processes | No local secrets storage; use external secret managers |
| **VII. Port Binding** | Export services via port binding | Use TLS on all exposed ports; avoid privileged ports (< 1024) |
| **VIII. Concurrency** | Scale out via the process model | Resource limits prevent DoS from scaling; quotas per namespace |
| **X. Dev/Prod Parity** | Keep development, staging, and production as similar as possible | Apply same security controls in all environments; test security in staging |
| **XI. Logs** | Treat logs as event streams | Never log secrets; use structured logging for security audit |
| **XII. Admin Processes** | Run admin/management tasks as one-off processes | RBAC for admin processes; audit all admin actions; avoid standing admin access |

**Example -- Applying 12-factor security principles in a Kubernetes deployment:**

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: twelve-factor-app
  namespace: production
spec:
  replicas: 3
  selector:
    matchLabels:
      app: twelve-factor-app
  template:
    metadata:
      labels:
        app: twelve-factor-app
    spec:
      automountServiceAccountToken: false   # Factor VI: no unnecessary state
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: app
        image: registry.company.com/app@sha256:abc123...  # Factor V: immutable release
        ports:
        - containerPort: 8443                 # Factor VII: TLS on bound port
          protocol: TCP
        env:
        - name: DATABASE_URL                  # Factor III: config from environment
          valueFrom:
            secretKeyRef:
              name: app-config
              key: database-url
        - name: LOG_LEVEL                     # Factor XI: configurable logging
          value: "info"
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true        # Factor VI: stateless process
          capabilities:
            drop:
            - ALL
        resources:                            # Factor VIII: bounded concurrency
          requests:
            cpu: "100m"
            memory: "128Mi"
          limits:
            cpu: "500m"
            memory: "256Mi"
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8443
            scheme: HTTPS
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8443
            scheme: HTTPS
```

---

## Practice Example

**Scenario:** A development team is preparing to deploy a new payment API to Kubernetes. The security team requires a comprehensive application security strategy covering the entire development lifecycle.

**Security checklist implementation:**

```
Phase 1: CODE (Developer workstation)
+-------------------------------------+
| [x] IDE security plugins (Semgrep)  |
| [x] Pre-commit hooks (gitleaks)     |
| [x] Dependency lock files           |
| [x] No hardcoded secrets            |
| [x] Input validation on all APIs    |
| [x] TLS for all service endpoints   |
+-------------------------------------+
          |
          v
Phase 2: BUILD (CI/CD Pipeline)
+-------------------------------------+
| [x] SAST scan (Semgrep/CodeQL)      |
| [x] Dependency audit (govulncheck)  |
| [x] Container image scan (Trivy)    |
| [x] SBOM generation (Syft)          |
| [x] Image signing (cosign)          |
| [x] Minimal base image (distroless) |
+-------------------------------------+
          |
          v
Phase 3: DEPLOY (Kubernetes)
+-------------------------------------+
| [x] Admission controller (Kyverno)  |
| [x] Image signature verification    |
| [x] Trusted registry enforcement    |
| [x] Pod Security Standards          |
| [x] Secrets from external vault     |
+-------------------------------------+
          |
          v
Phase 4: RUNTIME (Production)
+-------------------------------------+
| [x] Runtime detection (Falco)       |
| [x] Read-only root filesystem       |
| [x] Non-root user                   |
| [x] Network Policies                |
| [x] Resource limits                 |
| [x] Audit logging                   |
+-------------------------------------+
```

**Pre-commit hook to prevent secret leakage:**

```bash
#!/bin/bash
# .git/hooks/pre-commit

echo "Running gitleaks secret scan..."
gitleaks detect --staged --verbose
if [ $? -ne 0 ]; then
    echo "ERROR: Secrets detected in staged files. Commit blocked."
    echo "Remove secrets and use Kubernetes Secrets or an external vault."
    exit 1
fi

echo "Running Semgrep security scan..."
semgrep scan --config=p/security-audit --error .
if [ $? -ne 0 ]; then
    echo "ERROR: Security issues found. Please fix before committing."
    exit 1
fi

echo "Security checks passed."
```

---

## Key Points to Remember

1. **Shift security left.** Integrate SAST, dependency scanning, and secret detection into the development process (IDE, pre-commit hooks, CI/CD) rather than relying solely on runtime controls.

2. **SAST analyzes source code without running it; DAST tests running applications.** Both are needed. SAST catches code-level flaws early; DAST catches configuration and runtime issues. They are complementary, not alternatives.

3. **Dependencies are a major attack vector.** Use lock files, scan regularly with tools like `govulncheck` or `npm audit`, and minimize the number of third-party dependencies. Automate updates with Dependabot or Renovate.

4. **Never hardcode secrets in source code.** Use Kubernetes Secrets (with etcd encryption at rest), external secret managers (Vault, AWS Secrets Manager), or the External Secrets Operator. Scan for secrets with gitleaks or truffleHog.

5. **Kubernetes Secrets are base64-encoded, not encrypted by default.** You must enable EncryptionConfiguration at the API server level for at-rest encryption. For higher security, use external secret managers.

6. **Runtime security requires multiple controls working together:** read-only filesystems, non-root users, dropped capabilities, seccomp profiles, Network Policies, and runtime threat detection (Falco).

7. **The 12-factor app methodology directly supports security.** Factor III (Config) drives externalized secrets. Factor V (Build, Release, Run) drives immutable, signed images. Factor XI (Logs) drives secure audit logging. Know how these factors map to Kubernetes security practices.

---

## Study Resources

- [Kubernetes Documentation: Security](https://kubernetes.io/docs/concepts/security/)
- [Kubernetes Documentation: Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Kubernetes Documentation: Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- [The Twelve-Factor App](https://12factor.net/)
- [Falco Documentation](https://falco.org/docs/)
- [External Secrets Operator](https://external-secrets.io/)
- [Semgrep Documentation](https://semgrep.dev/docs/)
- [Gitleaks](https://github.com/gitleaks/gitleaks)

---

## Hands-On Practice

- [Lab: Namespace Isolation](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Deploy workloads with proper secret injection and security contexts
- [Lab: Runtime Security](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Apply runtime security controls including read-only filesystems and seccomp profiles
- [Lab: Image Scanning](../../labs/01-cloud-native-security/lab-02-image-security.md) -- Integrate SAST and image scanning into a CI/CD pipeline
- [Lab: Network Policies](../../labs/01-cloud-native-security/lab-03-isolation-techniques.md) -- Implement network-level application isolation
