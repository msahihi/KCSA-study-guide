# Observability

[Back to Domain 5: Platform Security](README.md)

## Overview

Security observability in Kubernetes is the ability to understand what is happening inside a cluster from a security perspective -- detecting anomalous behavior, tracking access patterns, and identifying potential breaches or policy violations. It encompasses logging, monitoring, tracing, and runtime security detection. The KCSA exam expects you to understand the different layers of observability, key tools like Falco and Prometheus, audit logging, and how eBPF enables deep kernel-level visibility without modifying application code.

## Key Topics

### Logging in Kubernetes

Kubernetes logging operates at three distinct levels, each providing different security insights:

#### Cluster-Level Logging

Cluster-level logging captures events from the Kubernetes control plane components:

- **API server audit logs**: Record all requests to the API server (who did what, when, and to which resource)
- **Controller manager logs**: Track reconciliation loops and resource state changes
- **Scheduler logs**: Record scheduling decisions
- **etcd logs**: Capture data store operations

```bash
# View API server logs (on a control plane node using static pods)
kubectl logs -n kube-system kube-apiserver-<node-name>

# View controller manager logs
kubectl logs -n kube-system kube-controller-manager-<node-name>

# View scheduler logs
kubectl logs -n kube-system kube-scheduler-<node-name>
```

#### Node-Level Logging

Node-level logging captures system and container runtime events:

- **kubelet logs**: Record pod lifecycle events, image pulls, and container starts/stops
- **Container runtime logs**: Track container creation, execution, and termination
- **System logs** (journald/syslog): Capture OS-level security events (SSH access, auth failures)

```bash
# View kubelet logs via journalctl
journalctl -u kubelet --since "1 hour ago"

# View container runtime logs (containerd)
journalctl -u containerd --since "1 hour ago"

# View system authentication logs
journalctl -u sshd --since "1 hour ago"
```

#### Application-Level Logging

Application-level logging captures events from workloads running inside containers:

```bash
# View logs from a specific pod
kubectl logs my-app-pod -n production

# View logs from a specific container in a multi-container pod
kubectl logs my-app-pod -c sidecar -n production

# Stream logs in real time
kubectl logs -f my-app-pod -n production

# View previous container logs (useful after a crash)
kubectl logs my-app-pod --previous -n production
```

**Security-relevant application log events**:

- Authentication failures and successes
- Authorization denials
- Input validation errors (potential injection attempts)
- Unusual API call patterns
- Sensitive data access

### Kubernetes Audit Logging

**Audit logging** is one of the most important security observability features in Kubernetes. The API server can log every request at configurable detail levels.

**Audit stages**:

- **RequestReceived**: Event generated as soon as the audit handler receives the request
- **ResponseStarted**: Response headers sent but body not yet sent (long-running requests only)
- **ResponseComplete**: Response body has been completed
- **Panic**: Events generated when a panic occurs

**Audit levels**:

| Level | Description |
|-------|-------------|
| **None** | Do not log events matching this rule |
| **Metadata** | Log request metadata (user, timestamp, resource, verb) but not request/response bodies |
| **Request** | Log metadata and request body, but not the response body |
| **RequestResponse** | Log metadata, request body, and response body (most verbose) |

```yaml
# audit-policy.yaml -- Kubernetes audit policy
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Do not log requests to the health check endpoints
  - level: None
    nonResourceURLs:
      - /healthz*
      - /readyz*
      - /livez*

  # Do not log watch requests (too noisy)
  - level: None
    verbs:
      - watch

  # Log Secret access at the Metadata level (do NOT log request/response bodies for secrets)
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]

  # Log all changes to pods at the RequestResponse level
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods"]
    verbs:
      - create
      - update
      - patch
      - delete

  # Log RBAC changes at the RequestResponse level
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]

  # Log exec/attach to pods (critical for security)
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]

  # Log everything else at the Metadata level
  - level: Metadata
    omitStages:
      - RequestReceived
```

```yaml
# API server configuration to enable audit logging
# In the kube-apiserver manifest (/etc/kubernetes/manifests/kube-apiserver.yaml):
spec:
  containers:
    - command:
        - kube-apiserver
        - --audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml
        - --audit-log-path=/var/log/kubernetes/audit/audit.log
        - --audit-log-maxage=30       # Days to retain old audit log files
        - --audit-log-maxbackup=10    # Number of old audit log files to retain
        - --audit-log-maxsize=100     # Max size in MB before rotation
      volumeMounts:
        - name: audit-policy
          mountPath: /etc/kubernetes/audit
          readOnly: true
        - name: audit-logs
          mountPath: /var/log/kubernetes/audit
  volumes:
    - name: audit-policy
      hostPath:
        path: /etc/kubernetes/audit
        type: DirectoryOrCreate
    - name: audit-logs
      hostPath:
        path: /var/log/kubernetes/audit
        type: DirectoryOrCreate
```

Audit logs can also be sent to **webhook backends** for real-time processing:

```yaml
# audit-webhook-config.yaml
apiVersion: v1
kind: Config
clusters:
  - name: audit-webhook
    cluster:
      server: https://siem.example.com/k8s-audit
      certificate-authority: /etc/kubernetes/pki/webhook-ca.crt
contexts:
  - name: audit-webhook
    context:
      cluster: audit-webhook
current-context: audit-webhook
```

### Monitoring with Prometheus and Grafana

**Prometheus** collects and stores metrics as time-series data. **Grafana** provides visualization and alerting dashboards.

Security-relevant metrics to monitor:

```yaml
# Example Prometheus alerting rules for security events
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: kubernetes-security-alerts
  namespace: monitoring
spec:
  groups:
    - name: kubernetes-security
      rules:
        # Alert on API server authentication failures
        - alert: HighAPIServerAuthFailures
          expr: rate(apiserver_authentication_attempts{result="failure"}[5m]) > 5
          for: 2m
          labels:
            severity: warning
          annotations:
            summary: "High rate of API server authentication failures"
            description: "{{ $value }} auth failures/sec in the last 5 minutes"

        # Alert when pods are running as root
        - alert: PodRunningAsRoot
          expr: count(kube_pod_container_status_running{} and on(pod,namespace) kube_pod_container_info{container_id!=""}) > 0
          for: 5m
          labels:
            severity: warning

        # Alert on anonymous API requests
        - alert: AnonymousAPIRequests
          expr: rate(apiserver_request_total{user="system:anonymous"}[5m]) > 0
          for: 1m
          labels:
            severity: critical
          annotations:
            summary: "Anonymous requests detected to the API server"

        # Alert on new privileged containers
        - alert: PrivilegedContainerCreated
          expr: increase(apiserver_request_total{verb="create",resource="pods"}[5m]) > 0
          for: 0m
          labels:
            severity: info
```

Key Kubernetes metrics for security monitoring:

- **`apiserver_request_total`**: Total API server requests by verb, resource, and response code
- **`apiserver_authentication_attempts`**: Authentication attempts and results
- **`apiserver_authorization_decisions`**: Authorization decisions (allowed/denied)
- **`etcd_request_duration_seconds`**: etcd performance (degradation could indicate an attack)
- **`kubelet_running_pods`**: Number of running pods per node
- **`container_memory_usage_bytes`**: Container memory usage (spikes may indicate cryptomining)
- **`container_cpu_usage_seconds_total`**: CPU usage (unusual patterns may indicate compromise)

### Falco for Runtime Security Monitoring

**Falco** (CNCF Graduated) is the de facto standard for runtime security monitoring in Kubernetes. It uses system call (syscall) monitoring to detect anomalous behavior at runtime.

How Falco works:

1. Captures system calls from the kernel using a kernel module or eBPF probe
2. Evaluates syscalls against a set of security rules
3. Generates alerts when rules are triggered

```yaml
# Falco DaemonSet deployment (simplified)
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: falco
  namespace: falco
spec:
  selector:
    matchLabels:
      app: falco
  template:
    metadata:
      labels:
        app: falco
    spec:
      serviceAccountName: falco
      containers:
        - name: falco
          image: falcosecurity/falco:0.37.1
          securityContext:
            privileged: true  # Required for kernel access
          volumeMounts:
            - name: dev
              mountPath: /host/dev
            - name: proc
              mountPath: /host/proc
              readOnly: true
            - name: etc
              mountPath: /host/etc
              readOnly: true
            - name: falco-rules
              mountPath: /etc/falco
      volumes:
        - name: dev
          hostPath:
            path: /dev
        - name: proc
          hostPath:
            path: /proc
        - name: etc
          hostPath:
            path: /etc
        - name: falco-rules
          configMap:
            name: falco-rules
```

```yaml
# Example Falco rules for Kubernetes security
# falco-rules.yaml
- rule: Terminal Shell in Container
  desc: A shell was opened in a container (potential exec into container)
  condition: >
    spawned_process and container and
    proc.name in (bash, sh, zsh, dash) and
    not proc.pname in (cron, crond)
  output: >
    Shell opened in container
    (user=%user.name container=%container.name
    image=%container.image.repository
    shell=%proc.name parent=%proc.pname
    namespace=%k8s.ns.name pod=%k8s.pod.name)
  priority: WARNING
  tags: [container, shell, mitre_execution]

- rule: Read Sensitive File in Container
  desc: A sensitive file was read inside a container
  condition: >
    open_read and container and
    fd.name in (/etc/shadow, /etc/passwd, /etc/pam.conf)
  output: >
    Sensitive file read in container
    (file=%fd.name user=%user.name
    container=%container.name
    image=%container.image.repository
    namespace=%k8s.ns.name pod=%k8s.pod.name)
  priority: WARNING
  tags: [container, filesystem, mitre_credential_access]

- rule: Write Below /etc in Container
  desc: An attempt to write below /etc in a container
  condition: >
    write and container and
    fd.name startswith /etc/
  output: >
    File written below /etc in container
    (file=%fd.name user=%user.name
    container=%container.name
    image=%container.image.repository)
  priority: ERROR
  tags: [container, filesystem, mitre_persistence]

- rule: Container Drift Detected
  desc: New executable detected that was not part of the original image
  condition: >
    spawned_process and container and
    not proc.name in (known_binaries)
  output: >
    Drift detected -- new binary executed in container
    (proc=%proc.name container=%container.name
    image=%container.image.repository)
  priority: ERROR
  tags: [container, drift, mitre_execution]
```

### Alert Management for Security Events

Effective security alerting requires:

- **Alert prioritization**: Not all events are equal; classify by severity (Critical, High, Medium, Low, Info)
- **Alert routing**: Route critical security alerts to on-call security engineers; lower-severity alerts to dashboards
- **Alert deduplication**: Prevent alert fatigue by deduplicating and correlating related events
- **Runbooks**: Maintain documented response procedures for each alert type
- **Escalation**: Define escalation paths for unacknowledged critical alerts

```yaml
# Alertmanager configuration for security alert routing
apiVersion: v1
kind: ConfigMap
metadata:
  name: alertmanager-config
  namespace: monitoring
data:
  alertmanager.yml: |
    global:
      resolve_timeout: 5m

    route:
      group_by: ['alertname', 'namespace']
      group_wait: 10s
      group_interval: 10s
      repeat_interval: 1h
      receiver: 'default'
      routes:
        - match:
            severity: critical
          receiver: 'security-team-pager'
          group_wait: 0s
          repeat_interval: 5m
        - match:
            severity: warning
          receiver: 'security-team-slack'

    receivers:
      - name: 'default'
        webhook_configs:
          - url: 'http://siem-collector:9093/alerts'
      - name: 'security-team-pager'
        pagerduty_configs:
          - service_key: '<pagerduty-key>'
      - name: 'security-team-slack'
        slack_configs:
          - api_url: 'https://hooks.slack.com/services/...'
            channel: '#security-alerts'
```

### SIEM Integration

**Security Information and Event Management (SIEM)** systems aggregate, correlate, and analyze security data from multiple sources:

- **Log forwarding**: Use Fluentd, Fluent Bit, or Vector to forward Kubernetes logs to SIEM
- **Audit log integration**: Stream API server audit logs to the SIEM via webhook backends
- **Falco alerts**: Forward Falco alerts to the SIEM via Falcosidekick
- **Metric correlation**: Combine metric anomalies with log events for comprehensive threat detection

```yaml
# Fluent Bit DaemonSet for forwarding logs to SIEM (simplified)
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: fluent-bit
  namespace: logging
spec:
  selector:
    matchLabels:
      app: fluent-bit
  template:
    metadata:
      labels:
        app: fluent-bit
    spec:
      serviceAccountName: fluent-bit
      containers:
        - name: fluent-bit
          image: fluent/fluent-bit:2.2
          volumeMounts:
            - name: varlog
              mountPath: /var/log
              readOnly: true
            - name: config
              mountPath: /fluent-bit/etc
      volumes:
        - name: varlog
          hostPath:
            path: /var/log
        - name: config
          configMap:
            name: fluent-bit-config
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: fluent-bit-config
  namespace: logging
data:
  fluent-bit.conf: |
    [SERVICE]
        Flush         5
        Log_Level     info
        Parsers_File  parsers.conf

    [INPUT]
        Name              tail
        Tag               kube.*
        Path              /var/log/containers/*.log
        Parser            cri
        Mem_Buf_Limit     5MB
        Skip_Long_Lines   On

    [INPUT]
        Name              tail
        Tag               audit.*
        Path              /var/log/kubernetes/audit/audit.log
        Parser            json
        Mem_Buf_Limit     10MB

    [FILTER]
        Name              kubernetes
        Match             kube.*
        Kube_URL          https://kubernetes.default.svc:443
        Kube_Tag_Prefix   kube.var.log.containers.

    [OUTPUT]
        Name              es
        Match             *
        Host              elasticsearch.logging.svc
        Port              9200
        Index             k8s-security-logs
        Type              _doc
```

### eBPF-Based Observability

**eBPF (extended Berkeley Packet Filter)** is a kernel technology that allows running sandboxed programs inside the Linux kernel without changing kernel source code or loading kernel modules. It is transforming Kubernetes security observability.

Key eBPF-based security tools:

- **Tetragon** (Cilium/Isovalent): Provides deep kernel-level security observability with real-time enforcement
- **Falco with eBPF probe**: Falco can use an eBPF probe instead of a kernel module for syscall capture
- **Cilium**: Uses eBPF for network observability, network policy enforcement, and transparent encryption
- **Pixie**: eBPF-based observability platform for Kubernetes

Advantages of eBPF over kernel modules:

- **Safety**: eBPF programs are verified by the kernel before execution; they cannot crash the kernel
- **Performance**: Runs in kernel space with minimal overhead
- **No kernel modifications**: Does not require loading custom kernel modules (more secure, easier to maintain)
- **Rich context**: Can correlate kernel events with Kubernetes metadata (pod, namespace, container)

```yaml
# Tetragon deployment for eBPF-based security observability
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: tetragon
  namespace: kube-system
spec:
  selector:
    matchLabels:
      app: tetragon
  template:
    metadata:
      labels:
        app: tetragon
    spec:
      containers:
        - name: tetragon
          image: quay.io/cilium/tetragon:v1.0.0
          securityContext:
            privileged: true
          volumeMounts:
            - name: bpf-maps
              mountPath: /sys/fs/bpf
            - name: host-proc
              mountPath: /proc
              readOnly: true
      volumes:
        - name: bpf-maps
          hostPath:
            path: /sys/fs/bpf
        - name: host-proc
          hostPath:
            path: /proc
```

```yaml
# Tetragon TracingPolicy to monitor sensitive file access
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: monitor-sensitive-files
spec:
  kprobes:
    - call: "fd_install"
      syscall: false
      args:
        - index: 0
          type: int
        - index: 1
          type: "file"
      selectors:
        - matchArgs:
            - index: 1
              operator: "Prefix"
              values:
                - "/etc/shadow"
                - "/etc/passwd"
                - "/etc/kubernetes/"
                - "/var/run/secrets/kubernetes.io/"
```

### Tracing

**Distributed tracing** tracks requests as they flow through microservices, providing visibility into:

- Service-to-service communication patterns
- Unexpected service dependencies
- Anomalous latency patterns that may indicate compromise
- Unauthorized communication paths between services

Tracing tools commonly used in Kubernetes:

- **Jaeger**: Open-source distributed tracing system (CNCF Graduated)
- **OpenTelemetry**: Unified framework for traces, metrics, and logs (CNCF project)
- **Zipkin**: Distributed tracing system

## Practice Example

**Scenario**: Set up comprehensive security observability for a production Kubernetes cluster with audit logging, Falco runtime detection, and metric-based alerting.

### Step 1: Configure audit logging

```yaml
# /etc/kubernetes/audit/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    nonResourceURLs: ["/healthz*", "/readyz*", "/livez*"]
  - level: None
    verbs: ["watch", "list"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach"]
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["*"]
  - level: Metadata
    omitStages: ["RequestReceived"]
```

### Step 2: Deploy Falco with security rules

```bash
# Install Falco using Helm
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set driver.kind=ebpf \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.slack.webhookurl="https://hooks.slack.com/services/..."
```

### Step 3: Create Prometheus security alerting rules

```yaml
# security-alerts.yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: security-alerts
  namespace: monitoring
spec:
  groups:
    - name: k8s-security
      interval: 30s
      rules:
        - alert: UnauthorizedAPIAccess
          expr: rate(apiserver_request_total{code=~"401|403"}[5m]) > 10
          for: 2m
          labels:
            severity: critical
          annotations:
            summary: "High rate of unauthorized API access attempts"
        - alert: PodExecDetected
          expr: increase(apiserver_request_total{verb="create",resource="pods",subresource="exec"}[5m]) > 0
          for: 0m
          labels:
            severity: warning
          annotations:
            summary: "kubectl exec detected in the cluster"
```

### Step 4: Verify the setup

```bash
# Trigger an audit event by exec-ing into a pod
kubectl exec -it test-pod -- /bin/sh

# Check audit logs for the event
cat /var/log/kubernetes/audit/audit.log | \
  jq 'select(.verb=="create" and .objectRef.subresource=="exec")'

# Check Falco logs for the shell detection
kubectl logs -n falco -l app.kubernetes.io/name=falco | grep "Terminal Shell"

# Verify Prometheus is scraping metrics
kubectl port-forward -n monitoring svc/prometheus 9090:9090 &
curl -s "localhost:9090/api/v1/query?query=apiserver_request_total" | jq '.data.result | length'
```

## Key Points to Remember

- **Kubernetes audit logging** has four levels: None, Metadata, Request, and RequestResponse. Never log Secret request/response bodies -- use Metadata level for secrets to avoid exposing sensitive data in logs.
- **Falco** is the CNCF standard for runtime security detection in Kubernetes. It monitors system calls and can detect container drift, shell access, sensitive file reads, and network anomalies using either a kernel module or eBPF probe.
- **eBPF** is the modern, preferred approach for kernel-level security observability because it is safer (verified by kernel), requires no kernel modules, and provides rich Kubernetes-aware context. Tetragon and Cilium are key eBPF-based tools.
- **Security-relevant metrics** to monitor include API server auth failures, authorization denials, pod exec events, anonymous requests, and resource usage anomalies (potential cryptomining).
- **SIEM integration** is achieved by forwarding audit logs, Falco alerts, and application logs using tools like Fluent Bit, Fluentd, or Falcosidekick.
- **Audit policies** should be carefully tuned to balance security visibility with performance and storage costs -- logging everything at RequestResponse level generates enormous volumes of data.
- **Three layers of logging** matter for security: cluster-level (API server, control plane), node-level (kubelet, runtime, OS), and application-level (workload logs).

## Study Resources

- [Kubernetes Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Falco Documentation](https://falco.org/docs/)
- [Prometheus Monitoring](https://prometheus.io/docs/)
- [Tetragon Documentation](https://tetragon.io/docs/)
- [Cilium eBPF Documentation](https://docs.cilium.io/)
- [Fluent Bit Documentation](https://docs.fluentbit.io/)
- [OpenTelemetry Documentation](https://opentelemetry.io/docs/)
- [Kubernetes Logging Architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/)

## Hands-On Practice

Practice exercises for security observability are available in the [labs/05-platform-security/](../../labs/05-platform-security/) directory.
