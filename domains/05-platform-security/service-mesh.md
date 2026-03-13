# Service Mesh

[Back to Domain 5: Platform Security](README.md)

## Overview

A service mesh is a dedicated infrastructure layer for managing service-to-service communication within a Kubernetes cluster. From a security perspective, service meshes provide automatic mutual TLS (mTLS) encryption, fine-grained authorization policies, and deep observability into traffic patterns -- all without requiring changes to application code. The KCSA exam expects you to understand how service meshes like Istio and Linkerd implement zero-trust networking, enforce traffic policies, and provide security-relevant observability.

## Key Topics

### Service Mesh Concepts

A **service mesh** works by deploying a lightweight proxy (called a **sidecar**) alongside each application pod. These proxies intercept all network traffic to and from the pod, enabling the mesh to enforce security policies transparently.

**Architecture components**:

- **Data plane**: The set of sidecar proxies (e.g., Envoy) that handle all service-to-service communication
- **Control plane**: The management layer that configures the proxies, distributes certificates, and enforces policies

**Major service mesh implementations**:

| Feature | Istio | Linkerd |
|---------|-------|---------|
| **Proxy** | Envoy | linkerd2-proxy (Rust-based) |
| **mTLS** | Automatic with Citadel/istiod | Automatic, on by default |
| **CNCF Status** | Graduated | Graduated |
| **Authorization** | Fine-grained with AuthorizationPolicy | Server/ServerAuthorization resources |
| **Complexity** | More features, higher complexity | Simpler, lighter weight |
| **Ambient mode** | Sidecar-less option (ztunnel) | N/A |

```yaml
# Istio sidecar injection -- enable for a namespace
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    istio-injection: enabled  # All pods in this namespace get an Envoy sidecar
```

```yaml
# Linkerd -- annotate a namespace for proxy injection
apiVersion: v1
kind: Namespace
metadata:
  name: production
  annotations:
    linkerd.io/inject: enabled
```

### mTLS Between Services

**Mutual TLS (mTLS)** is the cornerstone of service mesh security. Unlike standard TLS where only the server presents a certificate, mTLS requires both the client and server to authenticate with certificates.

How mTLS works in a service mesh:

1. The control plane acts as a **Certificate Authority (CA)** and issues short-lived certificates to each sidecar proxy
2. When Service A calls Service B, both sidecars present their certificates and verify each other's identity
3. All traffic between services is encrypted and authenticated
4. Certificates are automatically rotated (typically every 24 hours)

```yaml
# Istio PeerAuthentication -- enforce mTLS cluster-wide
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system  # Applies to the entire mesh
spec:
  mtls:
    mode: STRICT  # Only accept mTLS connections; reject plaintext
```

```yaml
# Istio PeerAuthentication -- permissive mode for migration
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: production
spec:
  mtls:
    mode: PERMISSIVE  # Accept both mTLS and plaintext (use during migration)
```

mTLS modes in Istio:

| Mode | Behavior | Use Case |
|------|----------|----------|
| **STRICT** | Only mTLS traffic is accepted | Production; zero-trust enforcement |
| **PERMISSIVE** | Both mTLS and plaintext are accepted | Migration period; onboarding services |
| **DISABLE** | mTLS is disabled | Debugging only; never in production |
| **UNSET** | Inherits from parent scope | Default behavior |

```yaml
# Linkerd -- mTLS is enabled by default for all meshed services
# Verify mTLS status with the linkerd CLI
```

```bash
# Verify mTLS is active between services (Linkerd)
linkerd viz edges deployment -n production
# The output shows whether connections are secured with mTLS

# Verify mTLS in Istio
istioctl x describe pod <pod-name> -n production
# Shows mTLS configuration and certificate details
```

### Service-to-Service Authentication and Authorization

Service meshes provide **identity-based** authentication and authorization, moving beyond network-level controls (IP addresses) to workload identity.

**Istio AuthorizationPolicy**:

```yaml
# Allow only the frontend service to access the payments service
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: payments-access
  namespace: production
spec:
  selector:
    matchLabels:
      app: payments
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "cluster.local/ns/production/sa/frontend"
      to:
        - operation:
            methods: ["GET", "POST"]
            paths: ["/api/v1/payments/*"]
```

```yaml
# Deny all traffic by default (zero-trust baseline)
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: deny-all
  namespace: production
spec:
  {}  # Empty spec denies all traffic
```

```yaml
# Istio -- deny specific traffic patterns
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: deny-external-access
  namespace: production
spec:
  selector:
    matchLabels:
      app: internal-api
  action: DENY
  rules:
    - from:
        - source:
            notNamespaces:
              - production
              - staging
```

**Linkerd ServerAuthorization**:

```yaml
# Linkerd Server -- define a server resource
apiVersion: policy.linkerd.io/v1beta3
kind: Server
metadata:
  name: payments-server
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: payments
  port: 8080
  proxyProtocol: HTTP/2
---
# Linkerd AuthorizationPolicy -- allow only frontend
apiVersion: policy.linkerd.io/v1alpha1
kind: AuthorizationPolicy
metadata:
  name: payments-authz
  namespace: production
spec:
  targetRef:
    group: policy.linkerd.io
    kind: Server
    name: payments-server
  requiredAuthenticationRefs:
    - name: frontend-identity
      kind: MeshTLSAuthentication
      group: policy.linkerd.io
---
apiVersion: policy.linkerd.io/v1alpha1
kind: MeshTLSAuthentication
metadata:
  name: frontend-identity
  namespace: production
spec:
  identities:
    - "frontend.production.serviceaccount.identity.linkerd.cluster.local"
```

### Traffic Policies

Service meshes enforce traffic policies that have security implications:

```yaml
# Istio DestinationRule -- enforce TLS for outbound connections
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata:
  name: payments-tls
  namespace: production
spec:
  host: payments.production.svc.cluster.local
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL  # Use Istio-managed mTLS
    connectionPool:
      tcp:
        maxConnections: 100
      http:
        h2UpgradePolicy: DEFAULT
        maxRequestsPerConnection: 10
    outlierDetection:
      consecutive5xxErrors: 5
      interval: 30s
      baseEjectionTime: 30s
```

```yaml
# Istio rate limiting with local rate limit filter
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: rate-limit
  namespace: production
spec:
  workloadSelector:
    labels:
      app: api-gateway
  configPatches:
    - applyTo: HTTP_FILTER
      match:
        context: SIDECAR_INBOUND
        listener:
          filterChain:
            filter:
              name: envoy.filters.network.http_connection_manager
      patch:
        operation: INSERT_BEFORE
        value:
          name: envoy.filters.http.local_ratelimit
          typed_config:
            "@type": type.googleapis.com/udpa.type.v1.TypedStruct
            type_url: type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
            value:
              stat_prefix: http_local_rate_limiter
              token_bucket:
                max_tokens: 100
                tokens_per_fill: 100
                fill_interval: 60s
```

### Ingress and Egress Gateways

**Ingress gateways** control traffic entering the mesh. **Egress gateways** control traffic leaving the mesh.

```yaml
# Istio Ingress Gateway -- secure entry point
apiVersion: networking.istio.io/v1
kind: Gateway
metadata:
  name: production-gateway
  namespace: production
spec:
  selector:
    istio: ingressgateway
  servers:
    - port:
        number: 443
        name: https
        protocol: HTTPS
      tls:
        mode: SIMPLE
        credentialName: production-tls-cert  # Kubernetes Secret with TLS cert
      hosts:
        - "app.example.com"
---
apiVersion: networking.istio.io/v1
kind: VirtualService
metadata:
  name: app-routing
  namespace: production
spec:
  hosts:
    - "app.example.com"
  gateways:
    - production-gateway
  http:
    - match:
        - uri:
            prefix: /api
      route:
        - destination:
            host: api-service
            port:
              number: 8080
```

```yaml
# Istio egress control -- restrict external access
apiVersion: networking.istio.io/v1
kind: ServiceEntry
metadata:
  name: allowed-external-apis
  namespace: production
spec:
  hosts:
    - "api.stripe.com"
    - "api.sendgrid.com"
  ports:
    - number: 443
      name: https
      protocol: TLS
  resolution: DNS
  location: MESH_EXTERNAL
---
# Istio Sidecar resource -- restrict egress to only known hosts
apiVersion: networking.istio.io/v1
kind: Sidecar
metadata:
  name: default
  namespace: production
spec:
  outboundTrafficPolicy:
    mode: REGISTRY_ONLY  # Only allow traffic to registered ServiceEntries
  egress:
    - hosts:
        - "production/*"
        - "istio-system/*"
        - "*/api.stripe.com"
        - "*/api.sendgrid.com"
```

### Zero-Trust Networking with Service Mesh

**Zero-trust** networking assumes no implicit trust based on network location. Every request must be authenticated, authorized, and encrypted. Service meshes implement zero-trust through:

1. **Identity-based authentication**: Every workload gets a cryptographic identity (SPIFFE ID) via its sidecar certificate
2. **Default deny**: No service can communicate unless explicitly allowed by an AuthorizationPolicy
3. **mTLS everywhere**: All traffic is encrypted and mutually authenticated
4. **Continuous verification**: Identity is verified on every request, not just at connection establishment
5. **Least-privilege access**: Authorization policies grant the minimum access needed

```yaml
# Zero-trust setup: deny-all baseline + explicit allow rules
# Step 1: Enforce STRICT mTLS mesh-wide
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
---
# Step 2: Deny all traffic by default in each namespace
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: deny-all
  namespace: production
spec:
  {}
---
# Step 3: Explicitly allow required communication paths
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-frontend-to-api
  namespace: production
spec:
  selector:
    matchLabels:
      app: api-service
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "cluster.local/ns/production/sa/frontend"
      to:
        - operation:
            methods: ["GET", "POST"]
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-api-to-database
  namespace: production
spec:
  selector:
    matchLabels:
      app: database
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "cluster.local/ns/production/sa/api-service"
      to:
        - operation:
            ports: ["5432"]
```

### Certificate Management in Mesh

Service meshes automate certificate management for mTLS:

- **Istio (istiod)**: Acts as a CA, issues workload certificates using SPIFFE identities (`spiffe://cluster.local/ns/<namespace>/sa/<service-account>`)
- **Linkerd**: Uses its own trust anchor and identity issuer to provide workload certificates
- **External CA integration**: Both Istio and Linkerd can integrate with external CAs (e.g., cert-manager, Vault)

```bash
# Istio -- inspect workload certificate
istioctl proxy-config secret <pod-name> -n production -o json | \
  jq '.dynamicActiveSecrets[0].secret.tlsCertificate.certificateChain.inlineBytes' | \
  tr -d '"' | base64 -d | openssl x509 -text -noout

# Check certificate expiry and SPIFFE identity
istioctl proxy-config secret <pod-name> -n production
```

```yaml
# Istio -- use cert-manager as external CA
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
spec:
  values:
    pilot:
      env:
        EXTERNAL_CA: ISTIOD_RA_KUBERNETES_API
  meshConfig:
    caCertificates:
      - pem: |
          -----BEGIN CERTIFICATE-----
          <intermediate CA certificate>
          -----END CERTIFICATE-----
```

### Observability Through Mesh

Service meshes provide rich security observability without application code changes:

- **Traffic metrics**: Request rates, error rates, latencies per service and per path
- **Access logs**: Detailed logs of every request passing through the mesh
- **Distributed tracing**: Automatic trace context propagation
- **mTLS status**: Visibility into which connections are encrypted

```bash
# Istio -- view access logs showing source/destination identity
kubectl logs <pod-name> -c istio-proxy -n production

# Linkerd -- view real-time traffic between services
linkerd viz top deployment/api-service -n production

# Linkerd -- view per-route metrics
linkerd viz routes deployment/api-service -n production

# Istio -- check mTLS status across the mesh
istioctl x describe pod <pod-name> -n production
```

```yaml
# Istio telemetry -- enable access logging
apiVersion: telemetry.istio.io/v1alpha1
kind: Telemetry
metadata:
  name: mesh-access-log
  namespace: istio-system
spec:
  accessLogging:
    - providers:
        - name: envoy
      filter:
        expression: "response.code >= 400"  # Only log errors
```

## Practice Example

**Scenario**: Implement a zero-trust service mesh for a microservices application with three services: frontend, api, and database. Only the frontend should be accessible from outside the mesh, the api should only accept requests from the frontend, and the database should only accept connections from the api.

### Step 1: Install Istio and enable sidecar injection

```bash
# Install Istio with the default profile
istioctl install --set profile=default -y

# Enable sidecar injection for the production namespace
kubectl label namespace production istio-injection=enabled
```

### Step 2: Enforce strict mTLS

```yaml
# strict-mtls.yaml
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
```

### Step 3: Apply deny-all baseline

```yaml
# deny-all.yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: deny-all
  namespace: production
spec:
  {}
```

### Step 4: Create explicit allow policies

```yaml
# authz-policies.yaml
# Allow ingress gateway to reach frontend
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-ingress-to-frontend
  namespace: production
spec:
  selector:
    matchLabels:
      app: frontend
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "cluster.local/ns/istio-system/sa/istio-ingressgateway-service-account"
---
# Allow frontend to reach api
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-frontend-to-api
  namespace: production
spec:
  selector:
    matchLabels:
      app: api
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "cluster.local/ns/production/sa/frontend"
      to:
        - operation:
            methods: ["GET", "POST", "PUT", "DELETE"]
---
# Allow api to reach database
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-api-to-database
  namespace: production
spec:
  selector:
    matchLabels:
      app: database
  action: ALLOW
  rules:
    - from:
        - source:
            principals:
              - "cluster.local/ns/production/sa/api"
      to:
        - operation:
            ports: ["5432"]
```

### Step 5: Verify the zero-trust setup

```bash
# Apply all policies
kubectl apply -f strict-mtls.yaml
kubectl apply -f deny-all.yaml
kubectl apply -f authz-policies.yaml

# Test: frontend -> api should work
kubectl exec deploy/frontend -n production -c frontend -- \
  curl -s http://api:8080/health
# Expected: 200 OK

# Test: frontend -> database should be DENIED
kubectl exec deploy/frontend -n production -c frontend -- \
  curl -s http://database:5432
# Expected: RBAC: access denied

# Test: api -> database should work
kubectl exec deploy/api -n production -c api -- \
  curl -s http://database:5432
# Expected: Connection established

# Verify mTLS is enforced
istioctl x describe pod $(kubectl get pods -n production -l app=api -o jsonpath='{.items[0].metadata.name}') -n production
```

## Key Points to Remember

- **Service meshes** use sidecar proxies (Envoy in Istio, linkerd2-proxy in Linkerd) to transparently handle service-to-service communication, providing mTLS, authorization, and observability without application code changes.
- **mTLS modes** in Istio are STRICT (mTLS only), PERMISSIVE (mTLS and plaintext), and DISABLE. Use PERMISSIVE during migration and STRICT in production for zero-trust enforcement.
- **Zero-trust networking** with a service mesh is implemented through three layers: enforce STRICT mTLS mesh-wide, apply a deny-all AuthorizationPolicy as a baseline, then create explicit ALLOW policies for each legitimate communication path.
- **Workload identity** in service meshes is based on SPIFFE IDs, which are derived from the Kubernetes ServiceAccount. AuthorizationPolicy rules reference these identities via the `principals` field.
- **Egress control** is critical for preventing data exfiltration. Use Istio's `outboundTrafficPolicy: REGISTRY_ONLY` mode combined with explicit ServiceEntry resources to allow only known external endpoints.
- **Certificate management** is automatic in service meshes -- the control plane acts as a CA, issuing and rotating short-lived certificates (typically 24-hour lifetime) to each sidecar proxy.
- **Observability through the mesh** provides security-relevant data including access logs, traffic metrics, mTLS status, and distributed traces without any application instrumentation.

## Study Resources

- [Istio Security Documentation](https://istio.io/latest/docs/concepts/security/)
- [Istio Authorization Policy](https://istio.io/latest/docs/reference/config/security/authorization-policy/)
- [Istio PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/)
- [Linkerd Authorization Policy](https://linkerd.io/2/reference/authorization-policy/)
- [SPIFFE Specification](https://spiffe.io/)
- [Envoy Proxy Documentation](https://www.envoyproxy.io/docs/)
- [CNCF Service Mesh Landscape](https://landscape.cncf.io/card-mode?category=service-mesh)

## Hands-On Practice

Practice exercises for service mesh security are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
