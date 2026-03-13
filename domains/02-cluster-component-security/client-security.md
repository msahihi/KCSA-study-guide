# Client Security

## Overview

**Client security** covers how users and systems authenticate to and interact with the Kubernetes API server. The primary client tool is **kubectl**, which uses a **kubeconfig** file to determine which cluster to connect to, what credentials to use, and what context to operate in. Since kubeconfig files often contain sensitive credentials (client certificates, bearer tokens, or references to credential plugins), protecting these files and understanding the various authentication mechanisms is critical for cluster security.

A compromised kubeconfig file or stolen credentials can give an attacker the same access level as the legitimate user, potentially including cluster-admin privileges. This topic covers kubectl security practices, kubeconfig protection, and the authentication methods available for human users and automation systems.

## Key Topics

### kubectl Security

**kubectl** is the command-line tool for interacting with the Kubernetes API server. It reads configuration from the kubeconfig file to determine how to authenticate.

```bash
# kubectl reads kubeconfig from (in order of precedence):
# 1. --kubeconfig flag
# 2. KUBECONFIG environment variable
# 3. Default: ~/.kube/config
```

#### kubectl Security Best Practices

| Practice | Description |
|----------|-------------|
| Use `--kubeconfig` explicitly | Avoid relying on the default path in shared environments |
| Avoid storing credentials in shell history | Use environment variables or credential helpers |
| Use `kubectl auth can-i` | Verify permissions before performing actions |
| Enable kubectl audit logging | Track who runs what commands |
| Use `--dry-run=server` | Validate changes without applying them |
| Restrict kubectl access | Not every developer needs kubectl access to production |

```bash
# Check what actions you can perform
kubectl auth can-i create pods -n production
# Output: yes/no

# Check all permissions in a namespace
kubectl auth can-i --list -n production

# Check as a specific user (requires admin access)
kubectl auth can-i create pods -n production --as=jane

# Dry-run a deployment before applying
kubectl apply -f deployment.yaml --dry-run=server
```

#### kubectl Proxy and Port-Forward Security

```bash
# kubectl proxy creates a local proxy to the API server
# WARNING: This bypasses authentication for local connections
kubectl proxy --port=8080
# Anyone with access to localhost:8080 can make API calls without authentication

# Port-forward security consideration
kubectl port-forward svc/my-service 8080:80
# Binds to localhost by default (safe)
# NEVER bind to 0.0.0.0 in production:
kubectl port-forward --address=0.0.0.0 svc/my-service 8080:80  # INSECURE
```

### Kubeconfig Security

The kubeconfig file is the most sensitive file on a developer's workstation. It contains everything needed to authenticate to one or more clusters.

#### Kubeconfig Structure

```yaml
# ~/.kube/config
apiVersion: v1
kind: Config
# Clusters define the API server endpoints and CA certificates
clusters:
- cluster:
    certificate-authority-data: <base64-ca-cert>
    server: https://cluster.example.com:6443
  name: production-cluster
- cluster:
    certificate-authority-data: <base64-ca-cert>
    server: https://staging.example.com:6443
  name: staging-cluster

# Users define authentication credentials
users:
- name: admin-user
  user:
    client-certificate-data: <base64-client-cert>    # Embedded certificate
    client-key-data: <base64-client-key>             # Embedded private key
- name: dev-user
  user:
    token: eyJhbGciOiJSUzI1NiIs...                  # Bearer token
- name: oidc-user
  user:
    exec:                                             # Exec-based auth plugin
      apiVersion: client.authentication.k8s.io/v1beta1
      command: gke-gcloud-auth-plugin
      args: []

# Contexts bind a cluster + user + optional namespace
contexts:
- context:
    cluster: production-cluster
    user: admin-user
    namespace: default
  name: production-admin
- context:
    cluster: staging-cluster
    user: dev-user
    namespace: development
  name: staging-dev

# Current context determines which cluster/user is active
current-context: staging-dev
```

#### Protecting Kubeconfig Files

```bash
# Set restrictive file permissions (owner read/write only)
chmod 600 ~/.kube/config

# Verify permissions
ls -la ~/.kube/config
# Expected: -rw------- 1 user user ... config

# Never commit kubeconfig to version control
echo ".kube/" >> ~/.gitignore

# Check if kubeconfig contains embedded credentials
grep -c "client-certificate-data\|client-key-data\|token:" ~/.kube/config
```

**Kubeconfig protection checklist:**

| Risk | Mitigation |
|------|------------|
| File permissions too open | Set `chmod 600` on kubeconfig |
| Committed to git | Add to `.gitignore`, scan repos for secrets |
| Shared between users | Each user should have their own kubeconfig with unique credentials |
| Embedded long-lived tokens | Use OIDC or exec-based plugins for short-lived credentials |
| Embedded client certificates | Use exec-based plugins or reference external files |
| Stale contexts | Regularly clean up unused contexts and credentials |
| Left on shared systems | Remove kubeconfig when done; use short-lived credentials |

### Context Management

Contexts allow switching between clusters and identities without modifying the kubeconfig.

```bash
# List all contexts
kubectl config get-contexts

# Show current context
kubectl config current-context

# Switch to a different context
kubectl config use-context production-admin

# Set default namespace for a context
kubectl config set-context --current --namespace=production

# Create a new context
kubectl config set-context staging-readonly \
  --cluster=staging-cluster \
  --user=readonly-user \
  --namespace=default
```

**Context security practices:**

- Use **descriptive context names** that indicate the cluster and access level (e.g., `production-admin`, `staging-dev`).
- Set a **default namespace** per context to avoid accidentally operating in the wrong namespace.
- Use **separate kubeconfig files** for different environments (production vs. development).
- Consider using tools like **kubectx/kubens** for safer context switching with visual confirmation.

```bash
# Use multiple kubeconfig files (merged at runtime)
export KUBECONFIG=~/.kube/production.config:~/.kube/staging.config

# Or specify per-command
kubectl --kubeconfig=~/.kube/production.config get pods
```

### Certificate-Based Authentication

The most common authentication method for cluster components and administrators.

```bash
# Generate a private key and CSR for a new user
openssl genrsa -out jane.key 2048
openssl req -new -key jane.key -out jane.csr -subj "/CN=jane/O=developers"

# Create a Kubernetes CSR object
cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: jane-csr
spec:
  request: $(cat jane.csr | base64 | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages:
  - client auth
  expirationSeconds: 86400    # 24 hours
EOF

# Approve the CSR
kubectl certificate approve jane-csr

# Extract the signed certificate
kubectl get csr jane-csr -o jsonpath='{.status.certificate}' | base64 -d > jane.crt

# Add to kubeconfig
kubectl config set-credentials jane \
  --client-certificate=jane.crt \
  --client-key=jane.key
```

**Certificate authentication characteristics:**

- **CN (Common Name)** becomes the username.
- **O (Organization)** becomes the group(s).
- Certificates **cannot be individually revoked** -- you must wait for expiry or rotate the CA.
- Use **short-lived certificates** (`expirationSeconds`) to limit the window of exposure.

### Token-Based Authentication

#### Service Account Tokens

```yaml
# Create a service account for automation
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ci-deployer
  namespace: production
---
# Create a token (v1.30 - bound, time-limited tokens are default)
apiVersion: v1
kind: Secret
metadata:
  name: ci-deployer-token
  namespace: production
  annotations:
    kubernetes.io/service-account.name: ci-deployer
type: kubernetes.io/service-account-token
```

```bash
# Request a short-lived token via TokenRequest API (preferred in v1.30)
kubectl create token ci-deployer -n production --duration=1h
```

- **Bound service account tokens** (default in v1.30) are time-limited and audience-bound.
- The **TokenRequest API** is the preferred way to obtain service account tokens for automation.
- Avoid using long-lived static tokens stored in Secrets.

#### Static Token Files (Avoid)

```bash
# INSECURE: Static token file (not recommended)
kube-apiserver --token-auth-file=/etc/kubernetes/tokens.csv

# tokens.csv format:
# token,user,uid,"group1,group2"
```

- Static tokens **cannot be rotated** without restarting the API server.
- They are stored in plaintext on the control plane node.
- **Never use static tokens in production.**

### OIDC Authentication

**OpenID Connect (OIDC)** is the recommended authentication method for human users in production.

```
User's Browser/CLI
     |
     v
+--------------------+
| Identity Provider  |  (Dex, Keycloak, Azure AD, Okta, Google)
| (OIDC Provider)    |
+--------+-----------+
         |
         | ID Token (JWT)
         v
+--------------------+
| kubectl            |  Sends ID token as bearer token
+--------+-----------+
         |
         | Authorization: Bearer <id-token>
         v
+--------------------+
| kube-apiserver     |  Validates token signature against OIDC provider's keys
| --oidc-issuer-url  |
| --oidc-client-id   |
+--------------------+
```

```yaml
# kubeconfig with OIDC configuration
users:
- name: oidc-user
  user:
    auth-provider:
      name: oidc
      config:
        idp-issuer-url: https://accounts.example.com
        client-id: kubernetes
        client-secret: <client-secret>
        id-token: <current-id-token>
        refresh-token: <refresh-token>
```

**OIDC advantages:**

- **Short-lived tokens**: ID tokens expire (typically 1 hour), requiring refresh.
- **Centralized identity**: Users managed in a single identity provider.
- **MFA support**: Identity providers can enforce multi-factor authentication.
- **Group claims**: Map IdP groups to Kubernetes RBAC groups.
- **No certificate management**: No need to issue and manage client certificates per user.

### Exec-Based Authentication Plugins

Exec-based authentication is the modern approach for integrating with cloud provider identity systems.

```yaml
# kubeconfig using exec-based auth (e.g., for GKE)
users:
- name: gke-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: gke-gcloud-auth-plugin
      installHint: "Install gke-gcloud-auth-plugin"
      provideClusterInfo: true

# kubeconfig using exec-based auth (e.g., for EKS)
users:
- name: eks-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args:
      - eks
      - get-token
      - --cluster-name
      - my-cluster
      - --region
      - us-west-2
```

```yaml
# kubeconfig using exec-based auth (e.g., for AKS)
users:
- name: aks-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubelogin
      args:
      - get-token
      - --login
      - devicecode
      - --server-id
      - <aad-server-app-id>
```

**Exec-based auth advantages:**

- **No embedded credentials**: Kubeconfig does not contain secrets; credentials are obtained dynamically.
- **Short-lived tokens**: Each invocation gets a fresh, time-limited token.
- **Cloud-native**: Integrates with cloud provider IAM (AWS IAM, GCP IAM, Azure AD).
- **MFA support**: Cloud provider MFA policies apply automatically.
- **Credential caching**: Plugins often cache tokens to avoid re-authentication for every command.

**Security considerations for exec plugins:**

- The exec command runs with the user's **local privileges** -- ensure the command is from a trusted source.
- Verify the **binary integrity** of exec plugins (use checksums, package managers).
- Exec plugins can be a **supply chain risk** if compromised.

## Practice Example

**Scenario:** Set up secure access for a new developer who needs read-only access to the staging cluster.

```bash
# Step 1: Generate a short-lived certificate for the developer
openssl genrsa -out alice.key 2048
openssl req -new -key alice.key -out alice.csr -subj "/CN=alice/O=developers"

# Step 2: Create and approve a CSR with 7-day expiry
cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: alice-csr
spec:
  request: $(cat alice.csr | base64 | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages:
  - client auth
  expirationSeconds: 604800
EOF

kubectl certificate approve alice-csr
kubectl get csr alice-csr -o jsonpath='{.status.certificate}' | base64 -d > alice.crt

# Step 3: Create a read-only ClusterRole binding
kubectl create clusterrolebinding alice-viewer \
  --clusterrole=view \
  --user=alice

# Step 4: Create a kubeconfig for the developer
kubectl config set-cluster staging \
  --server=https://staging.example.com:6443 \
  --certificate-authority=ca.crt \
  --kubeconfig=alice-kubeconfig

kubectl config set-credentials alice \
  --client-certificate=alice.crt \
  --client-key=alice.key \
  --kubeconfig=alice-kubeconfig

kubectl config set-context staging-alice \
  --cluster=staging \
  --user=alice \
  --namespace=development \
  --kubeconfig=alice-kubeconfig

kubectl config use-context staging-alice \
  --kubeconfig=alice-kubeconfig
```

```bash
# Step 5: Verify the developer's permissions
kubectl auth can-i get pods -n development --as=alice
# Output: yes

kubectl auth can-i create pods -n development --as=alice
# Output: no

kubectl auth can-i get secrets -n kube-system --as=alice
# Output: no

# Step 6: Securely share the kubeconfig
chmod 600 alice-kubeconfig
# Transfer securely (e.g., encrypted email, secrets manager)
# Instruct the developer to set chmod 600 on their end
```

## Key Points to Remember

- The **kubeconfig** file contains sensitive credentials -- always protect it with `chmod 600` and never commit it to version control.
- **OIDC authentication** is the recommended method for human users because tokens are short-lived and centrally managed.
- **Exec-based auth plugins** are the modern approach for cloud-managed clusters (EKS, GKE, AKS) -- they provide dynamic, short-lived credentials.
- **Certificate-based auth** maps CN to username and O to groups -- certificates cannot be individually revoked.
- **Service account tokens** in v1.30 are bound and time-limited by default; use the TokenRequest API for automation.
- **Never use static token files** in production -- they require API server restarts to rotate.
- Always use **`kubectl auth can-i`** to verify permissions before performing actions, and use **`--dry-run=server`** to validate changes.

## Study Resources

- [Authenticating](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)
- [Organizing Cluster Access Using kubeconfig Files](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/)
- [Configure Access to Multiple Clusters](https://kubernetes.io/docs/tasks/access-application-cluster/configure-access-multiple-clusters/)
- [Certificate Signing Requests](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/)
- [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
- [Checking API Access](https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access)

## Hands-On Practice

- [Lab: API Server Security](../../labs/02-cluster-component-security/lab-01-api-server-security.md)
