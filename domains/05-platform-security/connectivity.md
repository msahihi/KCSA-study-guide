# Connectivity

[Back to Domain 5: Platform Security](README.md)

## Overview

Kubernetes connectivity security encompasses how workloads are exposed to internal and external consumers, how traffic is encrypted in transit, and how ingress and egress traffic is controlled. This topic covers ingress controllers, TLS termination, API gateways, load balancer security, DNS security, and the various service exposure patterns available in Kubernetes. The KCSA exam tests your understanding of how to securely expose services while minimizing the cluster's attack surface.

## Key Topics

### Kubernetes Networking Security Fundamentals

Kubernetes networking follows a flat network model where every pod can communicate with every other pod by default. Security is applied through layers:

1. **Network Policies**: Restrict pod-to-pod communication (covered in Domain 3)
2. **Service types**: Control how services are exposed (ClusterIP, NodePort, LoadBalancer, ExternalName)
3. **Ingress controllers**: Manage external HTTP/HTTPS access
4. **Egress controls**: Restrict outbound traffic from the cluster
5. **Encryption in transit**: TLS for all communication

### Ingress Controllers Security

An **Ingress controller** is a reverse proxy that routes external HTTP/HTTPS traffic to services inside the cluster based on Ingress resource rules. Securing the ingress layer is critical because it is the primary entry point for external traffic.

**Common ingress controllers**:

- **NGINX Ingress Controller**: Most widely deployed; supports many security annotations
- **Traefik**: Cloud-native ingress with automatic TLS
- **HAProxy Ingress**: High-performance ingress controller
- **Envoy-based** (Contour, Emissary): Service mesh-friendly ingress options

```yaml
# Secure NGINX Ingress configuration
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: secure-app-ingress
  namespace: production
  annotations:
    # Force HTTPS redirect
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"

    # Security headers
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "X-Frame-Options: DENY";
      more_set_headers "X-Content-Type-Options: nosniff";
      more_set_headers "X-XSS-Protection: 1; mode=block";
      more_set_headers "Strict-Transport-Security: max-age=31536000; includeSubDomains";
      more_set_headers "Content-Security-Policy: default-src 'self'";
      more_set_headers "Referrer-Policy: strict-origin-when-cross-origin";

    # Rate limiting
    nginx.ingress.kubernetes.io/limit-rps: "10"
    nginx.ingress.kubernetes.io/limit-connections: "5"

    # Request size limits (prevent large payload attacks)
    nginx.ingress.kubernetes.io/proxy-body-size: "10m"

    # IP allowlisting
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8,172.16.0.0/12"

    # ModSecurity WAF (Web Application Firewall)
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
    nginx.ingress.kubernetes.io/modsecurity-snippet: |
      SecRuleEngine On
      SecRule REQUEST_HEADERS:Content-Type "text/plain" "id:1,phase:1,t:lowercase,deny,status:403"
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - app.example.com
      secretName: app-tls-cert
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: frontend
                port:
                  number: 8080
```

**Ingress controller security hardening**:

```yaml
# NGINX Ingress Controller ConfigMap for security hardening
apiVersion: v1
kind: ConfigMap
metadata:
  name: nginx-configuration
  namespace: ingress-nginx
data:
  # Disable server version header
  server-tokens: "false"

  # SSL/TLS configuration
  ssl-protocols: "TLSv1.2 TLSv1.3"
  ssl-ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
  ssl-prefer-server-ciphers: "true"

  # HSTS
  hsts: "true"
  hsts-max-age: "31536000"
  hsts-include-subdomains: "true"
  hsts-preload: "true"

  # Hide upstream headers
  hide-headers: "X-Powered-By,Server"

  # Enable OCSP stapling
  enable-ocsp: "true"

  # Limit request size
  proxy-body-size: "10m"

  # Timeouts
  proxy-connect-timeout: "10"
  proxy-read-timeout: "60"
  proxy-send-timeout: "60"
```

### TLS Termination

**TLS termination** is the process of decrypting TLS-encrypted traffic. It can happen at different points:

| Termination Point | Description | Security Implication |
|-------------------|-------------|---------------------|
| **Edge termination** | TLS terminated at the ingress controller | Traffic is unencrypted between ingress and pods; simplest to manage |
| **Passthrough** | TLS not terminated; encrypted traffic forwarded directly to pods | End-to-end encryption; pods must handle TLS |
| **Re-encryption** | TLS terminated at ingress, re-encrypted to pods | Both external and internal traffic encrypted; most overhead |

```yaml
# Edge termination (most common)
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: edge-termination
spec:
  tls:
    - hosts:
        - api.example.com
      secretName: api-tls-cert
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
                  number: 8080  # Unencrypted connection to the pod
```

```yaml
# TLS passthrough (end-to-end encryption)
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: passthrough-termination
  annotations:
    nginx.ingress.kubernetes.io/ssl-passthrough: "true"
spec:
  tls:
    - hosts:
        - secure-api.example.com
  rules:
    - host: secure-api.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: secure-api-service
                port:
                  number: 8443  # Pod handles TLS directly
```

```yaml
# Re-encryption (backend TLS)
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: reencrypt-termination
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"
    nginx.ingress.kubernetes.io/proxy-ssl-secret: "production/backend-ca"
spec:
  tls:
    - hosts:
        - api.example.com
      secretName: api-tls-cert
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
                  number: 8443  # Pod also uses TLS
```

### Egress Controls

**Egress controls** restrict outbound traffic from the cluster, preventing data exfiltration and limiting the blast radius of a compromised workload.

```yaml
# NetworkPolicy for egress control (basic Kubernetes)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: restrict-egress
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
    - Egress
  egress:
    # Allow DNS lookups
    - to: []
      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
    # Allow access to specific external services
    - to:
        - ipBlock:
            cidr: 203.0.113.0/24  # External API server range
      ports:
        - port: 443
          protocol: TCP
    # Allow access to internal services
    - to:
        - namespaceSelector:
            matchLabels:
              name: production
      ports:
        - port: 5432
          protocol: TCP
```

For more advanced egress control, use service mesh egress gateways (see [service-mesh.md](service-mesh.md)) or dedicated egress proxy solutions.

### API Gateway Security

**API gateways** sit in front of your services and provide security features beyond basic ingress:

- **Authentication**: OAuth2, JWT validation, API key verification
- **Authorization**: Fine-grained access control based on claims, scopes, or attributes
- **Rate limiting**: Per-client, per-endpoint rate limits
- **Request validation**: Schema validation for API requests
- **WAF**: Web Application Firewall integration
- **Logging**: Detailed access logging for audit

```yaml
# Example: Kong Ingress with JWT authentication
apiVersion: configuration.konghq.com/v1
kind: KongPlugin
metadata:
  name: jwt-auth
  namespace: production
plugin: jwt
config:
  claims_to_verify:
    - exp
  key_claim_name: iss
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-with-jwt
  namespace: production
  annotations:
    konghq.com/plugins: jwt-auth
spec:
  ingressClassName: kong
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /api/v1
            pathType: Prefix
            backend:
              service:
                name: api-service
                port:
                  number: 8080
```

```yaml
# OAuth2 proxy sidecar for authentication
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-with-oauth2
  namespace: production
spec:
  replicas: 2
  selector:
    matchLabels:
      app: api
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: oauth2-proxy
          image: quay.io/oauth2-proxy/oauth2-proxy:v7.5.1
          args:
            - --provider=oidc
            - --oidc-issuer-url=https://accounts.google.com
            - --client-id=$(CLIENT_ID)
            - --client-secret=$(CLIENT_SECRET)
            - --upstream=http://localhost:8080
            - --http-address=0.0.0.0:4180
            - --email-domain=example.com
            - --cookie-secure=true
            - --cookie-httponly=true
          ports:
            - containerPort: 4180
          env:
            - name: CLIENT_ID
              valueFrom:
                secretKeyRef:
                  name: oauth2-secrets
                  key: client-id
            - name: CLIENT_SECRET
              valueFrom:
                secretKeyRef:
                  name: oauth2-secrets
                  key: client-secret
        - name: api
          image: registry.example.com/api:v1.0.0
          ports:
            - containerPort: 8080
```

### Load Balancer Security

When using `type: LoadBalancer` services, security considerations include:

- **Cloud provider firewall rules**: Restrict source IPs at the load balancer level
- **Health check security**: Ensure health check endpoints do not expose sensitive information
- **Internal load balancers**: Use internal/private load balancers for services that should not be internet-facing
- **Source IP preservation**: Use `externalTrafficPolicy: Local` to preserve client IP for logging and access control

```yaml
# Secure LoadBalancer service
apiVersion: v1
kind: Service
metadata:
  name: secure-lb
  namespace: production
  annotations:
    # AWS: Create an internal load balancer
    service.beta.kubernetes.io/aws-load-balancer-internal: "true"
    # AWS: Restrict source IPs
    service.beta.kubernetes.io/aws-load-balancer-source-ranges: "10.0.0.0/8"
    # AWS: Use NLB with TLS termination
    service.beta.kubernetes.io/aws-load-balancer-type: "nlb"
    service.beta.kubernetes.io/aws-load-balancer-ssl-cert: "arn:aws:acm:us-east-1:123456789:certificate/abc123"
    service.beta.kubernetes.io/aws-load-balancer-ssl-ports: "443"
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local  # Preserve client source IP
  loadBalancerSourceRanges:     # Restrict source IPs (cloud-provider level)
    - 10.0.0.0/8
    - 172.16.0.0/12
  selector:
    app: api
  ports:
    - name: https
      port: 443
      targetPort: 8080
      protocol: TCP
```

### DNS Security

DNS is a critical component of Kubernetes networking. Securing DNS prevents cache poisoning, spoofing, and information leakage:

- **CoreDNS security**: Secure the cluster DNS service
- **DNS policies**: Control DNS resolution for pods
- **External DNS restrictions**: Limit which external DNS names pods can resolve
- **DNSSEC**: DNS Security Extensions for validating DNS responses

```yaml
# CoreDNS ConfigMap with security enhancements
apiVersion: v1
kind: ConfigMap
metadata:
  name: coredns
  namespace: kube-system
data:
  Corefile: |
    .:53 {
        errors
        health {
          lameduck 5s
        }
        ready
        kubernetes cluster.local in-addr.arpa ip6.arpa {
          pods insecure  # Use "verified" in production for stricter pod DNS
          fallthrough in-addr.arpa ip6.arpa
          ttl 30
        }
        prometheus :9153
        forward . /etc/resolv.conf {
          max_concurrent 1000
        }
        cache 30
        loop
        reload
        loadbalance
        log  # Enable DNS query logging for security monitoring
    }
```

```yaml
# Pod DNS policy configuration
apiVersion: v1
kind: Pod
metadata:
  name: secure-pod
spec:
  dnsPolicy: "None"  # Do not use cluster DNS; use custom DNS config
  dnsConfig:
    nameservers:
      - 10.96.0.10        # CoreDNS ClusterIP
    searches:
      - production.svc.cluster.local
      - svc.cluster.local
      - cluster.local
    options:
      - name: ndots
        value: "2"         # Reduce DNS search iterations
      - name: single-request-reopen
  containers:
    - name: app
      image: registry.example.com/app:v1.0.0
```

### Service Exposure Patterns

Kubernetes provides four service types for exposing workloads, each with different security implications:

| Service Type | Exposure | Security Implication |
|-------------|----------|---------------------|
| **ClusterIP** | Internal only (within the cluster) | Most secure; no external access. Default type. |
| **NodePort** | Exposes on a static port on each node (30000-32767) | Exposes a port on every node; harder to secure; bypasses ingress controls |
| **LoadBalancer** | Provisions an external cloud load balancer | Directly internet-facing (unless internal LB); relies on cloud provider security |
| **ExternalName** | DNS CNAME to an external service | No proxying; can expose internal DNS resolution to external manipulation |

```yaml
# ClusterIP (default, most secure for internal services)
apiVersion: v1
kind: Service
metadata:
  name: internal-api
  namespace: production
spec:
  type: ClusterIP
  selector:
    app: internal-api
  ports:
    - port: 8080
      targetPort: 8080
---
# NodePort (use with caution)
apiVersion: v1
kind: Service
metadata:
  name: debug-service
  namespace: development
spec:
  type: NodePort
  selector:
    app: debug
  ports:
    - port: 8080
      targetPort: 8080
      nodePort: 30080  # Accessible on every node at this port
---
# ExternalName (DNS alias to external service)
apiVersion: v1
kind: Service
metadata:
  name: external-db
  namespace: production
spec:
  type: ExternalName
  externalName: database.external.example.com
```

**Security best practices for service exposure**:

- Use **ClusterIP** for all internal services; never expose internal services via NodePort or LoadBalancer
- Use **Ingress** (not NodePort/LoadBalancer) for HTTP/HTTPS services to centralize TLS termination and security policies
- Restrict **NodePort** ranges with the `--service-node-port-range` API server flag
- Use **internal load balancers** for services that should only be accessible within the VPC/network
- Audit **ExternalName** services carefully, as they can redirect traffic to arbitrary external endpoints

### Network Encryption

Encrypting network traffic within the cluster provides defense against network-level attacks:

- **Service mesh mTLS**: Encrypts all pod-to-pod traffic (see [service-mesh.md](service-mesh.md))
- **WireGuard with Cilium**: Transparent encryption at the CNI level
- **IPsec with Calico**: Network-level encryption between nodes

```yaml
# Cilium WireGuard encryption (enabled via Helm values)
# helm install cilium cilium/cilium --set encryption.enabled=true --set encryption.type=wireguard
```

```bash
# Verify WireGuard encryption is active (Cilium)
cilium status | grep Encryption
# Expected: Encryption: Wireguard [NodeEncryption: Enabled]

# Verify encrypted tunnels
cilium encrypt status
```

## Practice Example

**Scenario**: Deploy a secure web application with HTTPS ingress, rate limiting, security headers, and restricted egress. The application should only be accessible via HTTPS, and the backend pods should only be able to reach the database and a specific external API.

### Step 1: Create the TLS secret

```bash
# Using cert-manager (preferred) or manually:
kubectl create secret tls webapp-tls \
  --cert=webapp.crt \
  --key=webapp.key \
  --namespace=production
```

### Step 2: Deploy the secure Ingress

```yaml
# secure-ingress.yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: webapp-ingress
  namespace: production
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
    nginx.ingress.kubernetes.io/limit-rps: "20"
    nginx.ingress.kubernetes.io/limit-connections: "10"
    nginx.ingress.kubernetes.io/proxy-body-size: "5m"
    nginx.ingress.kubernetes.io/server-tokens: "false"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload";
      more_set_headers "X-Content-Type-Options: nosniff";
      more_set_headers "X-Frame-Options: DENY";
    cert-manager.io/cluster-issuer: "letsencrypt-prod"
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - webapp.example.com
      secretName: webapp-tls
  rules:
    - host: webapp.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: webapp
                port:
                  number: 8080
```

### Step 3: Apply egress NetworkPolicy for the backend

```yaml
# backend-egress.yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-egress
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
    - Egress
  egress:
    # Allow DNS
    - ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
    # Allow database access
    - to:
        - podSelector:
            matchLabels:
              app: database
      ports:
        - port: 5432
          protocol: TCP
    # Allow external API access
    - to:
        - ipBlock:
            cidr: 203.0.113.50/32
      ports:
        - port: 443
          protocol: TCP
```

### Step 4: Verify the setup

```bash
# Apply configurations
kubectl apply -f secure-ingress.yaml
kubectl apply -f backend-egress.yaml

# Test HTTPS access
curl -v https://webapp.example.com
# Verify: TLS 1.2/1.3, security headers present, HSTS header

# Test HTTP redirect
curl -v http://webapp.example.com
# Verify: 308 redirect to HTTPS

# Test rate limiting
for i in $(seq 1 30); do curl -s -o /dev/null -w "%{http_code}\n" https://webapp.example.com; done
# After exceeding limit: 503 Service Temporarily Unavailable

# Test egress restrictions from the backend pod
kubectl exec deploy/backend -n production -- curl -s https://api.stripe.com
# Should be blocked by NetworkPolicy (unless 203.0.113.50 is the resolved IP)
```

## Key Points to Remember

- **Ingress controllers** are the primary entry point for external HTTP/HTTPS traffic. Always enforce TLS, add security headers (HSTS, X-Frame-Options, CSP), enable rate limiting, and hide server version information.
- **TLS termination** can happen at three points: edge (at ingress, simplest), passthrough (at the pod, most secure), or re-encryption (terminated and re-encrypted, defense in depth). Choose based on your security requirements.
- **Service types** have different security profiles: ClusterIP is most secure (internal-only), NodePort exposes ports on every node (avoid in production), LoadBalancer creates external endpoints (use internal LB annotations when possible), and ExternalName creates DNS aliases (audit carefully).
- **Egress controls** via NetworkPolicies prevent compromised pods from reaching unauthorized external endpoints. Always allow DNS (port 53) in egress policies, and restrict outbound access to only the specific IPs and ports needed.
- **The `AlwaysPullImages` admission controller**, combined with `imagePullPolicy: Always` and image digest references, ensures that pods always fetch verified images from the registry, preventing use of potentially tampered cached images.
- **API gateways** (Kong, Ambassador, APISIX) provide additional security layers beyond basic ingress, including JWT/OAuth2 authentication, request schema validation, and WAF integration.
- **Network encryption** at the CNI level (WireGuard via Cilium, IPsec via Calico) or service mesh level (mTLS via Istio/Linkerd) ensures all in-cluster traffic is encrypted, even between pods on the same node.

## Study Resources

- [Kubernetes Ingress](https://kubernetes.io/docs/concepts/services-networking/ingress/)
- [Kubernetes Services](https://kubernetes.io/docs/concepts/services-networking/service/)
- [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [NGINX Ingress Controller Annotations](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/)
- [Kubernetes DNS for Services and Pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)
- [Gateway API](https://gateway-api.sigs.k8s.io/)
- [Cilium Network Encryption](https://docs.cilium.io/en/stable/security/network/encryption/)

## Hands-On Practice

Practice exercises for connectivity security are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
