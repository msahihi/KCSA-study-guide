# Authentication

## Overview

Kubernetes authentication is the process of verifying the identity of a client (human user or service account) making requests to the API server. Kubernetes does not have a built-in user database; instead, it relies on external identity providers and multiple pluggable authentication strategies that can be enabled simultaneously. Understanding the authentication flow and each method's strengths and weaknesses is critical for the KCSA exam.

## Key Topics

### Authentication Flow

Every request to the Kubernetes API server goes through the following stages:

```
Client Request
     │
     ▼
┌─────────────────────┐
│   Authentication     │ ── Who are you? (identity)
│   (authn)            │    Multiple authenticators tried in order
└────────┬────────────┘
         │ Authenticated identity (user, groups, extra)
         ▼
┌─────────────────────┐
│   Authorization      │ ── Are you allowed? (permissions)
│   (authz)            │
└────────┬────────────┘
         │
         ▼
┌─────────────────────┐
│ Admission Control    │ ── Should this be modified/allowed?
└────────┬────────────┘
         │
         ▼
     API Server processes request
```

**Key principles:**

- **Multiple authenticators run in parallel** -- the first one that succeeds is used
- If **no authenticator succeeds**, the request is rejected with HTTP 401 Unauthorized
- Kubernetes distinguishes between **two types of accounts**: human users (external) and ServiceAccounts (managed by Kubernetes)
- **Human users are not represented as Kubernetes objects** -- they exist only as identities extracted from credentials

### Authentication Methods

#### 1. X.509 Client Certificates

The most common authentication method for cluster administrators and kubeadm-based clusters.

- The API server is configured with `--client-ca-file` pointing to a CA certificate
- Client presents a TLS certificate signed by that CA
- The **Common Name (CN)** becomes the username
- The **Organization (O)** fields become group memberships

```bash
# Generate a client certificate for user "alice" in group "developers"
openssl genrsa -out alice.key 2048

openssl req -new -key alice.key -out alice.csr \
  -subj "/CN=alice/O=developers"

# Sign with the cluster CA
openssl x509 -req -in alice.csr \
  -CA /etc/kubernetes/pki/ca.crt \
  -CAkey /etc/kubernetes/pki/ca.key \
  -CAcreateserial \
  -out alice.crt -days 365

# Configure kubectl to use the certificate
kubectl config set-credentials alice \
  --client-certificate=alice.crt \
  --client-key=alice.key

kubectl config set-context alice-context \
  --cluster=my-cluster \
  --user=alice
```

**Important limitations:**

- Certificates **cannot be revoked** individually (no CRL support in Kubernetes)
- To invalidate a certificate, you must rotate the entire CA
- Use short-lived certificates or prefer OIDC for better lifecycle management

#### 2. Bearer Tokens

A token is passed in the HTTP `Authorization` header:

```
Authorization: Bearer <token>
```

Several sub-types of bearer tokens exist:

**Static Token File (deprecated):**

- Configured via `--token-auth-file` on the API server
- CSV file format: `token,user,uid,"group1,group2"`
- **Not recommended** -- tokens are static, stored in plaintext, and require API server restart to change
- Still appears on the exam as a legacy concept

```csv
# /etc/kubernetes/tokens.csv (DEPRECATED - do not use in production)
abc123,admin,admin-uid,"system:masters"
def456,developer,dev-uid,"developers"
```

**Bootstrap Tokens:**

- Used for cluster bootstrapping (kubeadm)
- Format: `[a-z0-9]{6}.[a-z0-9]{16}`
- Stored as Secrets in `kube-system` namespace
- Have limited lifetime and scope

#### 3. ServiceAccount Tokens

ServiceAccounts are the built-in identity mechanism for workloads running inside the cluster.

**Bound ServiceAccount Tokens (recommended, default since v1.22):**

- Issued by the **TokenRequest API**
- **Time-bound** -- have an expiration time (default 1 hour, auto-refreshed by kubelet)
- **Audience-bound** -- tied to a specific audience (API server)
- **Object-bound** -- tied to a specific pod; invalidated when the pod is deleted
- Projected into pods via a **projected volume**

```yaml
# Pod with a bound service account token (default behavior in v1.22+)
apiVersion: v1
kind: Pod
metadata:
  name: my-app
spec:
  serviceAccountName: my-service-account
  automountServiceAccountToken: true  # default is true
  containers:
    - name: app
      image: myapp:1.0
      # Token is automatically mounted at:
      # /var/run/secrets/kubernetes.io/serviceaccount/token
```

**Legacy ServiceAccount Tokens (non-expiring, deprecated):**

- Automatically created as Secrets prior to v1.24
- **Do not expire** -- persist until manually deleted
- Starting in v1.24, auto-creation of Secret-based tokens was removed
- Starting in v1.29, legacy tokens that are unused are automatically purged

```yaml
# Legacy token Secret (auto-created in pre-v1.24 clusters)
apiVersion: v1
kind: Secret
metadata:
  name: my-sa-token-xxxxx
  annotations:
    kubernetes.io/service-account.name: my-service-account
type: kubernetes.io/service-account-token
```

**TokenRequest API (explicit token requests):**

```bash
# Request a token for a service account with a specific audience and duration
kubectl create token my-service-account \
  --audience=https://my-api.example.com \
  --duration=2h

# Request a token bound to a specific namespace
kubectl create token my-service-account -n production
```

#### 4. OpenID Connect (OIDC)

OIDC is the recommended authentication method for human users in production clusters.

- Integrates with external identity providers (Google, Azure AD, Okta, Keycloak, Dex)
- API server validates the OIDC **ID token** (a JWT)
- Does **not** handle the OIDC login flow -- a separate tool (e.g., `kubelogin`) or `kubectl oidc-login` is needed

```
┌──────────┐    1. Login     ┌──────────────┐
│  User    │ ──────────────► │ OIDC Provider │
│ (kubectl)│ ◄────────────── │ (Keycloak,   │
└────┬─────┘  2. ID Token    │  Okta, etc.) │
     │                        └──────────────┘
     │ 3. API request with ID token
     ▼
┌──────────────┐
│  API Server  │  4. Validates JWT signature, issuer, audience
│              │     Extracts username & groups from claims
└──────────────┘
```

**API server OIDC flags:**

```bash
kube-apiserver \
  --oidc-issuer-url=https://accounts.google.com \
  --oidc-client-id=my-kubernetes-client \
  --oidc-username-claim=email \
  --oidc-groups-claim=groups \
  --oidc-username-prefix="oidc:" \
  --oidc-groups-prefix="oidc:" \
  --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt
```

**Key OIDC concepts for the exam:**

- The API server **only validates tokens** -- it does not initiate the OIDC flow
- Tokens are **JWTs** signed by the OIDC provider
- The API server uses `--oidc-username-claim` to extract the username (commonly `email` or `sub`)
- The API server uses `--oidc-groups-claim` to extract group memberships
- **Prefixes** prevent collisions with other authentication methods

#### 5. Authenticating Proxy

An authenticating proxy sits in front of the API server and handles authentication externally.

- The proxy authenticates the user and sets HTTP headers with the identity
- The API server trusts the proxy based on a client certificate

```bash
kube-apiserver \
  --requestheader-client-ca-file=/etc/kubernetes/pki/proxy-ca.crt \
  --requestheader-allowed-names=front-proxy-client \
  --requestheader-username-headers=X-Remote-User \
  --requestheader-group-headers=X-Remote-Group \
  --requestheader-extra-headers-prefix=X-Remote-Extra-
```

#### 6. Authentication Webhook

Delegates authentication to an external webhook service.

```bash
kube-apiserver \
  --authentication-token-webhook-config-file=/etc/kubernetes/webhook-config.yaml
```

```yaml
# webhook-config.yaml
apiVersion: v1
kind: Config
clusters:
  - name: authn-webhook
    cluster:
      server: https://authn.example.com/authenticate
      certificate-authority: /etc/kubernetes/pki/webhook-ca.crt
users:
  - name: kube-apiserver
    user:
      client-certificate: /etc/kubernetes/pki/webhook-client.crt
      client-key: /etc/kubernetes/pki/webhook-client.key
contexts:
  - context:
      cluster: authn-webhook
      user: kube-apiserver
    name: webhook
current-context: webhook
```

### User Identity Attributes

After successful authentication, the API server extracts the following identity attributes:

| Attribute | Description | Example |
|-----------|-------------|---------|
| **Username** | Unique identifier for the user | `alice`, `system:serviceaccount:default:myapp` |
| **UID** | Unique user identifier | `abc-123-def` |
| **Groups** | Set of group names | `developers`, `system:authenticated` |
| **Extra** | Additional string key-value pairs | Provider-specific data |

**Built-in groups:**

- `system:authenticated` -- all authenticated users
- `system:unauthenticated` -- requests that fail all authentication (if anonymous auth is enabled)
- `system:masters` -- superuser group that bypasses all authorization (use with extreme caution)
- `system:serviceaccounts` -- all service accounts in all namespaces
- `system:serviceaccounts:<namespace>` -- all service accounts in a specific namespace

### Anonymous Authentication

- Enabled by default via `--anonymous-auth=true`
- Requests that fail all authenticators get username `system:anonymous` and group `system:unauthenticated`
- RBAC should restrict what anonymous users can do
- Consider disabling for high-security clusters

## Practice Example

**Scenario:** You need to set up OIDC authentication for your cluster using Keycloak as the identity provider, and create a ServiceAccount with a short-lived bound token for a CI/CD pipeline.

```yaml
# Step 1: Create a ServiceAccount for CI/CD
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cicd-pipeline
  namespace: cicd
automountServiceAccountToken: false
```

```bash
# Step 2: Request a short-lived token for the CI/CD ServiceAccount
kubectl create token cicd-pipeline \
  -n cicd \
  --duration=30m \
  --audience=https://kubernetes.default.svc

# Step 3: Use the token in a CI/CD pipeline
export TOKEN=$(kubectl create token cicd-pipeline -n cicd --duration=30m)

kubectl --token="$TOKEN" get pods -n cicd
```

```yaml
# Step 4: Configure a kubeconfig for a human user using OIDC
apiVersion: v1
kind: Config
clusters:
  - name: production
    cluster:
      server: https://k8s-api.example.com:6443
      certificate-authority-data: <base64-ca-cert>
users:
  - name: alice
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: kubectl
        args:
          - oidc-login
          - get-token
          - --oidc-issuer-url=https://keycloak.example.com/realms/kubernetes
          - --oidc-client-id=kubernetes
          - --oidc-client-secret=<client-secret>
contexts:
  - name: production
    context:
      cluster: production
      user: alice
      namespace: default
current-context: production
```

```yaml
# Step 5: Pod that explicitly opts out of automounting the service account token
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
  namespace: production
spec:
  serviceAccountName: default
  automountServiceAccountToken: false
  containers:
    - name: app
      image: myapp:2.0
```

## Key Points to Remember

1. **Kubernetes has no built-in user store** -- human users are external. Only ServiceAccounts are managed by Kubernetes as objects.

2. **Multiple authentication methods can be active simultaneously** -- the API server tries all configured authenticators and uses the first one that succeeds.

3. **Bound ServiceAccount tokens replaced legacy tokens** -- since v1.22, projected bound tokens (time-bound, audience-bound, object-bound) are the default. Legacy non-expiring Secret-based tokens are deprecated.

4. **X.509 certificates cannot be individually revoked** -- this is a significant limitation. Short-lived certificates or OIDC are better for user authentication.

5. **OIDC is recommended for human users** -- the API server only validates the token; it does not perform the login flow. A separate OIDC client is needed.

6. **The `system:masters` group bypasses all RBAC** -- any user in this group has unrestricted access. Use it sparingly and audit its usage.

7. **Disable `automountServiceAccountToken`** when pods do not need to call the Kubernetes API -- this reduces the attack surface if a pod is compromised.

## Study Resources

- [Authenticating - Official Documentation](https://kubernetes.io/docs/reference/access-authn-authz/authentication/)
- [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
- [Configure Service Accounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)
- [TokenRequest API](https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/)
- [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/)
- [Certificate Signing Requests](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/)

## Hands-On Practice

Practice exercises for Authentication are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
