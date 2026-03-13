# PKI (Public Key Infrastructure)

[Back to Domain 5: Platform Security](README.md)

## Overview

Public Key Infrastructure (PKI) is foundational to Kubernetes security. Every component in a Kubernetes cluster -- the API server, kubelet, etcd, controller manager, and scheduler -- communicates over TLS, and their identities are established through X.509 certificates issued by the cluster's Certificate Authority (CA). The KCSA exam expects you to understand how Kubernetes manages certificates, the role of Certificate Signing Requests (CSRs), certificate rotation, and how tools like cert-manager automate certificate lifecycle management for workloads.

## Key Topics

### PKI in Kubernetes

Kubernetes uses a PKI-based trust model where a **root Certificate Authority (CA)** is the trust anchor for the entire cluster. Every component presents a certificate signed by this CA (or a chain leading to it) to prove its identity.

**Key certificates in a Kubernetes cluster**:

| Certificate | Purpose | Used By |
|-------------|---------|---------|
| **Cluster CA** (`ca.crt` / `ca.key`) | Root of trust; signs all other cluster certificates | All components |
| **API server serving cert** | TLS certificate for the API server HTTPS endpoint | kube-apiserver |
| **API server kubelet client cert** | API server uses this to authenticate to kubelets | kube-apiserver |
| **kubelet client cert** | kubelet authenticates to the API server | kubelet |
| **kubelet serving cert** | TLS certificate for kubelet's HTTPS endpoint | kubelet |
| **etcd server cert** | TLS certificate for etcd peer and client communication | etcd |
| **etcd peer cert** | Certificate for etcd cluster member communication | etcd |
| **Front proxy CA and cert** | Used for API aggregation (extension API servers) | kube-apiserver |
| **Controller manager cert** | Controller manager authenticates to the API server | kube-controller-manager |
| **Scheduler cert** | Scheduler authenticates to the API server | kube-scheduler |
| **Service account signing key** | Signs service account tokens | kube-controller-manager |

```bash
# View the cluster CA certificate on a kubeadm cluster
openssl x509 -in /etc/kubernetes/pki/ca.crt -text -noout

# List all certificates in a kubeadm cluster
ls -la /etc/kubernetes/pki/
# ca.crt, ca.key                           -- Cluster CA
# apiserver.crt, apiserver.key             -- API server serving certificate
# apiserver-kubelet-client.crt/key         -- API server client cert for kubelets
# apiserver-etcd-client.crt/key            -- API server client cert for etcd
# front-proxy-ca.crt, front-proxy-ca.key   -- Front proxy CA
# front-proxy-client.crt/key               -- Front proxy client cert
# etcd/ca.crt, etcd/ca.key                 -- etcd CA
# etcd/server.crt, etcd/server.key         -- etcd server cert
# etcd/peer.crt, etcd/peer.key             -- etcd peer cert
# etcd/healthcheck-client.crt/key          -- etcd healthcheck client cert
# sa.key, sa.pub                           -- Service account signing key pair
```

### Certificate Authorities (Cluster CA)

The **cluster CA** is the root of trust for all certificates in the cluster:

- By default, kubeadm generates a **self-signed root CA** during `kubeadm init`
- The CA certificate is distributed to all nodes and included in kubeconfig files
- The CA private key (`ca.key`) must be **strictly protected** -- compromise of this key means total cluster compromise
- In production, consider using an **external CA** or an **intermediate CA** signed by your organization's root CA

```bash
# Inspect the cluster CA certificate
openssl x509 -in /etc/kubernetes/pki/ca.crt -text -noout
# Check: Subject, Issuer, Validity, Key Usage (Certificate Sign, CRL Sign)

# Verify that a certificate was signed by the cluster CA
openssl verify -CAfile /etc/kubernetes/pki/ca.crt /etc/kubernetes/pki/apiserver.crt
```

### Certificate Signing Requests (CSR)

Kubernetes provides a **CertificateSigningRequest** API that allows users and components to request certificates from the cluster CA.

```yaml
# Create a CSR for a new user
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: developer-john
spec:
  request: <base64-encoded-CSR>
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 86400  # 24 hours
  usages:
    - client auth
```

```bash
# Step-by-step: Create a certificate for a new user using the CSR API

# 1. Generate a private key
openssl genrsa -out john.key 2048

# 2. Create a CSR (Certificate Signing Request)
openssl req -new -key john.key -out john.csr -subj "/CN=john/O=developers"

# 3. Encode the CSR in base64
CSR_BASE64=$(cat john.csr | base64 | tr -d '\n')

# 4. Create a Kubernetes CSR resource
cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: john-csr
spec:
  request: ${CSR_BASE64}
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 604800  # 7 days
  usages:
    - client auth
EOF

# 5. Approve the CSR (requires appropriate RBAC permissions)
kubectl certificate approve john-csr

# 6. Retrieve the signed certificate
kubectl get csr john-csr -o jsonpath='{.status.certificate}' | base64 -d > john.crt

# 7. View the issued certificate
openssl x509 -in john.crt -text -noout

# 8. Create a kubeconfig entry for the user
kubectl config set-credentials john \
  --client-certificate=john.crt \
  --client-key=john.key

kubectl config set-context john-context \
  --cluster=my-cluster \
  --user=john \
  --namespace=development
```

**Built-in signer names**:

| Signer | Purpose | Auto-approved |
|--------|---------|---------------|
| `kubernetes.io/kube-apiserver-client` | Client certificates for authenticating to the API server | No |
| `kubernetes.io/kube-apiserver-client-kubelet` | Client certificates for kubelets | Yes (with NodeCSRApproval) |
| `kubernetes.io/kubelet-serving` | Serving certificates for kubelets | No |
| `kubernetes.io/legacy-unknown` | Legacy; should not be used in v1.30+ | No |

### TLS Certificates for Components

Each Kubernetes component requires specific certificates with correct **Subject Alternative Names (SANs)** and **Key Usages**:

**API Server Certificate**:

```bash
# View API server certificate details
openssl x509 -in /etc/kubernetes/pki/apiserver.crt -text -noout

# Expected SANs include:
# - DNS: kubernetes, kubernetes.default, kubernetes.default.svc,
#         kubernetes.default.svc.cluster.local, <hostname>
# - IP: <API server IP>, 10.96.0.1 (default ClusterIP for kubernetes service)

# Expected Key Usages:
# - Digital Signature
# - Key Encipherment
# - Extended Key Usage: TLS Web Server Authentication
```

**etcd Certificates**:

```bash
# etcd requires separate certificates for:
# 1. Server certificate (etcd serving TLS)
# 2. Peer certificate (etcd cluster member communication)
# 3. Client certificates (API server connecting to etcd)

# Verify etcd server certificate
openssl x509 -in /etc/kubernetes/pki/etcd/server.crt -text -noout

# Verify etcd peer certificate
openssl x509 -in /etc/kubernetes/pki/etcd/peer.crt -text -noout

# Check etcd health using client certificate
etcdctl endpoint health \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/healthcheck-client.crt \
  --key=/etc/kubernetes/pki/etcd/healthcheck-client.key
```

**kubelet Certificates**:

```bash
# kubelet uses:
# 1. Client certificate to authenticate to the API server
# 2. Serving certificate for its HTTPS endpoint (metrics, exec, logs)

# View kubelet client certificate
openssl x509 -in /var/lib/kubelet/pki/kubelet-client-current.pem -text -noout

# The kubelet client cert CN is typically: system:node:<node-name>
# The O (Organization) is: system:nodes
```

### cert-manager for Certificate Lifecycle

**cert-manager** (CNCF project) automates the management and issuance of TLS certificates within Kubernetes. It supports multiple certificate authorities and integrates with the Kubernetes API.

```yaml
# Install cert-manager (typically via Helm)
# helm install cert-manager jetstack/cert-manager --namespace cert-manager --set installCRDs=true

# ClusterIssuer using a self-signed CA
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: selfsigned-issuer
spec:
  selfSigned: {}
---
# Create a CA certificate using the self-signed issuer
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: my-ca
  namespace: cert-manager
spec:
  isCA: true
  commonName: my-organization-ca
  secretName: my-ca-secret
  duration: 87600h  # 10 years
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: selfsigned-issuer
    kind: ClusterIssuer
    group: cert-manager.io
---
# ClusterIssuer using the CA we just created
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: my-ca-issuer
spec:
  ca:
    secretName: my-ca-secret
```

```yaml
# Request a TLS certificate for a workload
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-server-tls
  namespace: production
spec:
  secretName: api-server-tls-secret  # Secret where cert and key will be stored
  duration: 2160h    # 90 days
  renewBefore: 360h  # Renew 15 days before expiry
  subject:
    organizations:
      - my-organization
  commonName: api.example.com
  dnsNames:
    - api.example.com
    - api.production.svc.cluster.local
  ipAddresses:
    - 10.0.0.100
  privateKey:
    algorithm: RSA
    encoding: PKCS1
    size: 2048
  issuerRef:
    name: my-ca-issuer
    kind: ClusterIssuer
    group: cert-manager.io
```

```yaml
# cert-manager with Let's Encrypt (ACME)
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: admin@example.com
    privateKeySecretRef:
      name: letsencrypt-prod-key
    solvers:
      - http01:
          ingress:
            class: nginx
```

```yaml
# Automatic TLS for Ingress resources using cert-manager annotations
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-ingress
  namespace: production
  annotations:
    cert-manager.io/cluster-issuer: "letsencrypt-prod"
spec:
  tls:
    - hosts:
        - api.example.com
      secretName: api-tls-cert  # cert-manager will create/manage this Secret
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: api-service
                port:
                  number: 8080
```

### Certificate Rotation

Certificate rotation is critical to maintaining cluster security. Expired certificates cause cluster outages; compromised certificates require immediate rotation.

**kubeadm certificate rotation**:

```bash
# Check certificate expiry dates
kubeadm certs check-expiration

# Sample output:
# CERTIFICATE                EXPIRES                  RESIDUAL TIME
# admin.conf                 Mar 13, 2027 12:00 UTC   364d
# apiserver                  Mar 13, 2027 12:00 UTC   364d
# apiserver-etcd-client      Mar 13, 2027 12:00 UTC   364d
# apiserver-kubelet-client   Mar 13, 2027 12:00 UTC   364d
# controller-manager.conf    Mar 13, 2027 12:00 UTC   364d
# etcd-healthcheck-client    Mar 13, 2027 12:00 UTC   364d
# etcd-peer                  Mar 13, 2027 12:00 UTC   364d
# etcd-server                Mar 13, 2027 12:00 UTC   364d
# front-proxy-client         Mar 13, 2027 12:00 UTC   364d
# scheduler.conf             Mar 13, 2027 12:00 UTC   364d

# Renew all certificates
kubeadm certs renew all

# Renew a specific certificate
kubeadm certs renew apiserver

# After renewal, restart the affected components
# For static pod components, kubeadm automatically restarts them
# For the kubelet, restart the service:
systemctl restart kubelet
```

**kubelet certificate rotation**:

```yaml
# kubelet configuration for automatic certificate rotation
# /var/lib/kubelet/config.yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
rotateCertificates: true              # Enable automatic client cert rotation
serverTLSBootstrap: true              # Enable automatic serving cert rotation
```

```bash
# The kubelet automatically requests new certificates via the CSR API
# when rotateCertificates is enabled.
# Check current kubelet certificate
openssl x509 -in /var/lib/kubelet/pki/kubelet-client-current.pem -text -noout | grep "Not After"
```

### kubeadm Certificates Management

kubeadm provides comprehensive certificate management commands:

```bash
# Initialize a new cluster (generates all certificates)
kubeadm init

# Generate certificates only (without initializing the cluster)
kubeadm init phase certs all

# Generate a specific certificate
kubeadm init phase certs apiserver

# View certificate configuration
kubeadm config print init-defaults

# Use custom certificates (bring your own CA)
# Place your CA cert and key in /etc/kubernetes/pki/ before running kubeadm init
# kubeadm will use your CA to sign all other certificates
mkdir -p /etc/kubernetes/pki
cp my-ca.crt /etc/kubernetes/pki/ca.crt
cp my-ca.key /etc/kubernetes/pki/ca.key
kubeadm init  # Will use your CA
```

**kubeadm default certificate validity**:

- CA certificates: **10 years**
- All other certificates: **1 year**
- Certificates are renewed automatically during `kubeadm upgrade`

### Intermediate CAs

Using **intermediate CAs** improves security by keeping the root CA offline:

```
Root CA (offline, vault)
  |
  +-- Intermediate CA (cluster CA)
        |
        +-- API server cert
        +-- kubelet cert
        +-- etcd cert
        +-- ...
```

Benefits:

- The root CA private key stays offline and is never exposed to the cluster
- If the intermediate CA is compromised, you can revoke it without replacing the root
- Different clusters can have different intermediate CAs, all chaining to the same root

```bash
# Create an intermediate CA for Kubernetes
# 1. Generate intermediate CA key
openssl genrsa -out intermediate-ca.key 4096

# 2. Create a CSR for the intermediate CA
openssl req -new -key intermediate-ca.key \
  -out intermediate-ca.csr \
  -subj "/CN=Kubernetes Intermediate CA/O=MyOrg"

# 3. Sign with the root CA (done offline)
openssl x509 -req -in intermediate-ca.csr \
  -CA root-ca.crt -CAkey root-ca.key \
  -CAcreateserial \
  -out intermediate-ca.crt \
  -days 3650 \
  -extensions v3_ca \
  -extfile <(echo "[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign")

# 4. Create the certificate chain
cat intermediate-ca.crt root-ca.crt > ca-chain.crt

# 5. Place in kubeadm PKI directory
cp intermediate-ca.crt /etc/kubernetes/pki/ca.crt
cp intermediate-ca.key /etc/kubernetes/pki/ca.key
```

### mTLS Setup

Setting up mutual TLS between custom services within Kubernetes:

```yaml
# Using cert-manager to issue mTLS certificates for custom services
# Server certificate
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: server-mtls-cert
  namespace: production
spec:
  secretName: server-mtls-secret
  duration: 720h  # 30 days
  renewBefore: 168h  # 7 days
  commonName: my-server.production.svc.cluster.local
  dnsNames:
    - my-server
    - my-server.production
    - my-server.production.svc
    - my-server.production.svc.cluster.local
  usages:
    - server auth
    - client auth  # Include both for mTLS
  issuerRef:
    name: my-ca-issuer
    kind: ClusterIssuer
---
# Client certificate
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: client-mtls-cert
  namespace: production
spec:
  secretName: client-mtls-secret
  duration: 720h
  renewBefore: 168h
  commonName: my-client
  usages:
    - client auth
  issuerRef:
    name: my-ca-issuer
    kind: ClusterIssuer
```

```yaml
# Pod using mTLS certificates from cert-manager
apiVersion: v1
kind: Pod
metadata:
  name: mtls-server
  namespace: production
spec:
  containers:
    - name: server
      image: my-app:v1.0.0
      volumeMounts:
        - name: tls-certs
          mountPath: /etc/tls
          readOnly: true
      env:
        - name: TLS_CERT_FILE
          value: /etc/tls/tls.crt
        - name: TLS_KEY_FILE
          value: /etc/tls/tls.key
        - name: TLS_CA_FILE
          value: /etc/tls/ca.crt
  volumes:
    - name: tls-certs
      secret:
        secretName: server-mtls-secret
```

## Practice Example

**Scenario**: A new developer named Alice needs certificate-based authentication to access the Kubernetes cluster with read-only access to the `development` namespace.

### Step 1: Generate Alice's private key and CSR

```bash
# Generate private key
openssl genrsa -out alice.key 2048

# Create CSR with appropriate CN and O
# CN = username, O = group (used for RBAC)
openssl req -new -key alice.key -out alice.csr \
  -subj "/CN=alice/O=development-readonly"
```

### Step 2: Submit the CSR to Kubernetes

```bash
CSR_CONTENT=$(cat alice.csr | base64 | tr -d '\n')

cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: alice-csr
spec:
  request: ${CSR_CONTENT}
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: 2592000  # 30 days
  usages:
    - client auth
EOF
```

### Step 3: Approve and retrieve the certificate

```bash
# Approve the CSR
kubectl certificate approve alice-csr

# Retrieve the signed certificate
kubectl get csr alice-csr -o jsonpath='{.status.certificate}' | base64 -d > alice.crt

# Verify the certificate
openssl x509 -in alice.crt -text -noout | grep -E "Subject:|Not After"
```

### Step 4: Create RBAC for Alice's group

```yaml
# rbac-readonly.yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: readonly
  namespace: development
rules:
  - apiGroups: ["", "apps", "batch"]
    resources: ["pods", "deployments", "services", "jobs", "configmaps"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: readonly-binding
  namespace: development
subjects:
  - kind: Group
    name: development-readonly
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: readonly
  apiGroup: rbac.authorization.k8s.io
```

### Step 5: Configure Alice's kubeconfig

```bash
# Set credentials
kubectl config set-credentials alice \
  --client-certificate=alice.crt \
  --client-key=alice.key \
  --embed-certs=true \
  --kubeconfig=alice-kubeconfig.yaml

# Set cluster info
kubectl config set-cluster my-cluster \
  --server=https://api.example.com:6443 \
  --certificate-authority=/etc/kubernetes/pki/ca.crt \
  --embed-certs=true \
  --kubeconfig=alice-kubeconfig.yaml

# Set context
kubectl config set-context alice-context \
  --cluster=my-cluster \
  --user=alice \
  --namespace=development \
  --kubeconfig=alice-kubeconfig.yaml

# Set default context
kubectl config use-context alice-context --kubeconfig=alice-kubeconfig.yaml

# Test
kubectl --kubeconfig=alice-kubeconfig.yaml get pods -n development  # Should work
kubectl --kubeconfig=alice-kubeconfig.yaml get pods -n kube-system  # Should be denied
```

## Key Points to Remember

- **Kubernetes PKI** consists of at least two CAs: the cluster CA (signs API server, kubelet, and controller certificates) and the etcd CA (signs etcd server and peer certificates). The front-proxy CA is a third CA used for API aggregation.
- **Certificate Signing Requests (CSRs)** in Kubernetes use the `certificates.k8s.io/v1` API. The `signerName` field determines which signer handles the request, and CSRs must be explicitly approved (except kubelet bootstrap CSRs with auto-approval enabled).
- **kubeadm** generates certificates with a **1-year validity** by default (CA certificates are 10 years). Use `kubeadm certs check-expiration` to monitor and `kubeadm certs renew all` to rotate them. Certificates are also renewed during `kubeadm upgrade`.
- **cert-manager** automates the entire certificate lifecycle for workloads: issuance, renewal, and revocation. It supports multiple issuers including self-signed, CA-based, ACME (Let's Encrypt), Vault, and Venafi.
- **kubelet certificate rotation** is enabled with `rotateCertificates: true` in the kubelet configuration. The kubelet automatically requests new certificates via the CSR API before the current ones expire.
- **The CA private key** (`ca.key`) is the most sensitive asset in a Kubernetes cluster. Its compromise allows an attacker to issue arbitrary certificates and impersonate any component. In production, use intermediate CAs and keep the root CA offline.
- **mTLS** between custom services can be set up using cert-manager to issue both server and client certificates signed by the same CA, then mounting the certificates into pods as Kubernetes Secrets.

## Study Resources

- [Kubernetes PKI Certificates and Requirements](https://kubernetes.io/docs/setup/best-practices/certificates/)
- [Certificate Signing Requests](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/)
- [Managing TLS in a Cluster](https://kubernetes.io/docs/tasks/tls/managing-tls-in-a-cluster/)
- [kubeadm Certificates Management](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-certs/)
- [cert-manager Documentation](https://cert-manager.io/docs/)
- [Kubernetes the Hard Way - Provisioning PKI](https://github.com/kelseyhightower/kubernetes-the-hard-way)

## Hands-On Practice

Practice exercises for PKI are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
