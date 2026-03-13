# Denial of Service

## Overview

Denial of Service (DoS) in Kubernetes encompasses attacks that degrade or eliminate the availability of cluster resources, workloads, or the control plane itself. Unlike traditional network-based DoS, Kubernetes-specific DoS attacks often exploit the platform's resource scheduling, API server processing, or storage subsystems. The KCSA exam tests your understanding of how resource exhaustion occurs, what Kubernetes-native mechanisms exist to prevent it, and how to design resilient clusters.

## Key Topics

### DoS Attack Vectors in Kubernetes

Kubernetes clusters are vulnerable to DoS at multiple layers:

```
+------------------------------------------------------------------+
|                      DoS Attack Vectors                          |
+------------------------------------------------------------------+
|                                                                  |
|  Control Plane Attacks          |  Data Plane Attacks            |
|  - API server flooding          |  - CPU/memory exhaustion       |
|  - etcd storage exhaustion      |  - Storage volume filling      |
|  - Webhook timeout chains       |  - Network bandwidth abuse     |
|  - Large object creation        |  - Fork bombs in containers    |
|  - Watch API abuse              |  - Log flooding                |
|                                 |  - Noisy neighbor effects      |
+------------------------------------------------------------------+
```

### Resource Exhaustion Attacks

#### CPU and Memory Exhaustion

A malicious or buggy container without resource limits can consume all available CPU and memory on a node, starving other pods.

```yaml
# Dangerous: Pod without resource limits (no constraints)
apiVersion: v1
kind: Pod
metadata:
  name: resource-hog
spec:
  containers:
  - name: hog
    image: stress-ng:latest
    command: ["stress-ng", "--vm", "4", "--vm-bytes", "8G", "--timeout", "0"]
    # No resources.limits defined -- can consume all node resources
```

**Impact:** Other pods on the same node are starved of CPU and memory. The OOM killer may terminate critical system pods (kubelet, kube-proxy). In severe cases, the node becomes `NotReady`.

#### Storage Exhaustion

An attacker can fill local storage or PersistentVolumes, impacting the node and other workloads:

```yaml
# Pod that fills local ephemeral storage
apiVersion: v1
kind: Pod
metadata:
  name: storage-bomb
spec:
  containers:
  - name: filler
    image: busybox
    command: ["/bin/sh", "-c"]
    args: ["dd if=/dev/zero of=/tmp/fill bs=1M count=100000"]
    # No ephemeral storage limits
```

#### Network Bandwidth Abuse

A pod generating excessive network traffic can overwhelm node networking and impact other pods:

```bash
# Inside a compromised pod -- flood traffic
iperf3 -c target-service -t 0 -P 100
```

### Fork Bombs in Containers

A **fork bomb** is a classic DoS technique where a process continuously forks itself, rapidly exhausting the process table:

```bash
# Classic fork bomb (DO NOT RUN)
:(){ :|:& };:
```

**Kubernetes defense -- PID limits:**

```yaml
# kubelet configuration to limit PIDs per pod
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
podPidsLimit: 1024        # Maximum PIDs per pod
evictionHard:
  pid.available: "100"    # Evict pods if PIDs drop below 100
```

The kubelet enforces PID limits through the Linux cgroup `pids.max` setting, preventing any single pod from consuming all PIDs on a node.

### Resource Limits and Requests as Defense

**Resource requests and limits** are the primary defense against resource exhaustion DoS:

```yaml
# Properly constrained pod
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
spec:
  containers:
  - name: app
    image: registry.example.com/app:v1.0.0
    resources:
      requests:
        cpu: "250m"          # Guaranteed minimum: 0.25 CPU cores
        memory: "256Mi"      # Guaranteed minimum: 256 MiB
        ephemeral-storage: "1Gi"
      limits:
        cpu: "500m"          # Hard cap: 0.5 CPU cores
        memory: "512Mi"      # Hard cap: 512 MiB -- OOM killed if exceeded
        ephemeral-storage: "2Gi"  # Evicted if exceeded
```

**Key concepts:**

- **Requests** -- The minimum resources guaranteed to the container. Used by the scheduler for placement decisions.
- **Limits** -- The maximum resources the container can use. CPU is throttled; memory exceeding the limit triggers OOM kill.
- **QoS Classes** -- Based on requests and limits:
  - **Guaranteed** -- requests == limits for all containers (highest priority, least likely to be evicted)
  - **Burstable** -- requests < limits (medium priority)
  - **BestEffort** -- no requests or limits (lowest priority, first to be evicted)

### LimitRanges

**LimitRanges** enforce minimum, maximum, and default resource constraints at the namespace level:

```yaml
# LimitRange: Force every container to have resource constraints
apiVersion: v1
kind: LimitRange
metadata:
  name: resource-constraints
  namespace: production
spec:
  limits:
  # Default limits and requests for containers
  - type: Container
    default:
      cpu: "500m"
      memory: "512Mi"
    defaultRequest:
      cpu: "100m"
      memory: "128Mi"
    max:
      cpu: "2"
      memory: "4Gi"
    min:
      cpu: "50m"
      memory: "64Mi"
  # Limit for PersistentVolumeClaims
  - type: PersistentVolumeClaim
    max:
      storage: "10Gi"
    min:
      storage: "1Gi"
  # Limit for pods (aggregate of all containers)
  - type: Pod
    max:
      cpu: "4"
      memory: "8Gi"
```

**What LimitRanges do:**

- Automatically inject default requests/limits if a pod does not specify them
- Reject pods that request more than the maximum or less than the minimum
- Ensure no single pod can request excessive resources

### ResourceQuotas

**ResourceQuotas** limit the total aggregate resources consumed within a namespace:

```yaml
# ResourceQuota: Cap total resources for a namespace
apiVersion: v1
kind: ResourceQuota
metadata:
  name: namespace-quota
  namespace: tenant-a
spec:
  hard:
    # Compute resources
    requests.cpu: "10"          # Total CPU requests across all pods
    requests.memory: "20Gi"     # Total memory requests
    limits.cpu: "20"            # Total CPU limits
    limits.memory: "40Gi"       # Total memory limits
    # Object counts
    pods: "50"                  # Maximum number of pods
    services: "20"              # Maximum number of services
    secrets: "100"              # Maximum number of secrets
    configmaps: "100"           # Maximum number of configmaps
    persistentvolumeclaims: "10"
    # Storage
    requests.storage: "100Gi"   # Total PVC storage
    # Workload controllers
    count/deployments.apps: "20"
    count/cronjobs.batch: "5"
    count/jobs.batch: "10"
```

**Why quotas prevent DoS:**

- An attacker in namespace `tenant-a` cannot consume more than the quota allows, even if they create many pods
- Object count limits prevent creating thousands of pods/services to exhaust etcd and API server resources
- Storage quotas prevent filling all available persistent storage

### API Server Rate Limiting

The **API Priority and Fairness (APF)** system (stable since v1.29) replaces the older `--max-requests-inflight` flag with a more sophisticated queueing mechanism:

```yaml
# FlowSchema: Limit requests from a specific user or group
apiVersion: flowcontrol.apiserver.k8s.io/v1
kind: FlowSchema
metadata:
  name: restrict-tenant-api-calls
spec:
  priorityLevelConfiguration:
    name: tenant-level
  matchingPrecedence: 1000
  rules:
  - subjects:
    - kind: Group
      group:
        name: "tenant-users"
  distinguisherMethod:
    type: ByUser
  resourceRules:
  - verbs: ["*"]
    apiGroups: ["*"]
    resources: ["*"]
    namespaces: ["*"]
---
# PriorityLevelConfiguration: Define the rate limits
apiVersion: flowcontrol.apiserver.k8s.io/v1
kind: PriorityLevelConfiguration
metadata:
  name: tenant-level
spec:
  type: Limited
  limited:
    nominalConcurrencyShares: 10  # Relative share of API server capacity
    lendablePercent: 0            # Cannot borrow from other levels
    limitResponse:
      type: Queue
      queuing:
        queues: 16
        handSize: 4
        queueLengthLimit: 50
```

**Key concepts:**

- **FlowSchemas** classify incoming requests by user, group, service account, or namespace
- **PriorityLevelConfigurations** define how many concurrent requests each flow can have
- System-critical requests (leader election, node heartbeats) get higher priority
- User/tenant requests can be queued or rejected when the server is overloaded

### Priority and Preemption

Kubernetes **PriorityClasses** ensure critical workloads are not evicted by DoS attacks:

```yaml
# PriorityClass for critical system workloads
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: critical-workload
value: 1000000
globalDefault: false
preemptionPolicy: PreemptLowerPriority
description: "For critical production workloads that must not be preempted"
---
# PriorityClass for regular tenant workloads
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: tenant-workload
value: 100
globalDefault: true
preemptionPolicy: PreemptLowerPriority
description: "Default priority for tenant workloads"
---
# Critical pod using the high-priority class
apiVersion: v1
kind: Pod
metadata:
  name: critical-service
spec:
  priorityClassName: critical-workload
  containers:
  - name: app
    image: registry.example.com/critical:v1.0.0
    resources:
      requests:
        cpu: "1"
        memory: "2Gi"
      limits:
        cpu: "2"
        memory: "4Gi"
```

**How preemption helps during DoS:**

- If a node is full due to resource-hogging pods, the scheduler can **preempt** (evict) lower-priority pods to make room for higher-priority ones
- System-critical pods (kube-system) have built-in priorities (`system-cluster-critical`, `system-node-critical`) that protect them from eviction

### Pod Disruption Budgets

**PodDisruptionBudgets (PDBs)** protect against disruption of critical services during voluntary evictions:

```yaml
# PDB: Ensure at least 2 replicas of the web service are always available
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: web-service-pdb
  namespace: production
spec:
  minAvailable: 2        # At least 2 pods must be running at all times
  # Alternative: maxUnavailable: 1
  selector:
    matchLabels:
      app: web-service
```

**Note:** PDBs protect against *voluntary* disruptions (drains, evictions) but not against node failures or OOM kills.

### Network-Level DoS Mitigation

```yaml
# Network Policy: Rate-limit exposure by restricting ingress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: limit-ingress
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  ingress:
  # Only allow traffic from the ingress controller
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-system
      podSelector:
        matchLabels:
          app: nginx-ingress
    ports:
    - protocol: TCP
      port: 8080
```

Additional network-level defenses:

- **Ingress controller rate limiting** -- Configure rate limits at the ingress layer (e.g., NGINX `limit_req`)
- **Cloud load balancer DoS protection** -- Use cloud provider DDoS protection features (AWS Shield, GCP Cloud Armor)
- **Service mesh rate limiting** -- Istio/Linkerd can enforce per-service rate limits
- **Network Policies** -- Restrict which pods can receive traffic, reducing the blast radius

## Practice Example

**Scenario:** A multi-tenant cluster has no resource constraints. A user in `tenant-b` deploys a pod that consumes all available memory on a node, causing other tenants' pods to be OOM-killed.

**Mitigation: Implement LimitRange, ResourceQuota, and PriorityClasses.**

```yaml
# 1. LimitRange: Force resource limits on every container
apiVersion: v1
kind: LimitRange
metadata:
  name: mandatory-limits
  namespace: tenant-b
spec:
  limits:
  - type: Container
    default:
      cpu: "500m"
      memory: "512Mi"
    defaultRequest:
      cpu: "100m"
      memory: "128Mi"
    max:
      cpu: "2"
      memory: "2Gi"
---
# 2. ResourceQuota: Cap total namespace consumption
apiVersion: v1
kind: ResourceQuota
metadata:
  name: tenant-b-quota
  namespace: tenant-b
spec:
  hard:
    requests.cpu: "4"
    requests.memory: "8Gi"
    limits.cpu: "8"
    limits.memory: "16Gi"
    pods: "20"
    count/cronjobs.batch: "3"
---
# 3. PriorityClass: Protect critical workloads from preemption
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata:
  name: tenant-default
value: 100
globalDefault: false
description: "Default priority for tenant workloads -- can be preempted by system workloads"
```

## Key Points to Remember

- **Resource limits are mandatory for DoS prevention** -- pods without limits can consume unbounded CPU, memory, and storage on a node.
- **LimitRanges** enforce per-container/per-pod resource constraints and inject defaults; **ResourceQuotas** enforce aggregate limits per namespace.
- **API Priority and Fairness (APF)** is the Kubernetes v1.30 mechanism for API server rate limiting, replacing the older `--max-requests-inflight` flag.
- **QoS classes** (Guaranteed > Burstable > BestEffort) determine eviction order -- BestEffort pods are evicted first under resource pressure.
- **PriorityClasses with preemption** ensure that critical workloads survive when the cluster is under resource pressure from DoS.
- **Fork bombs** are mitigated by the kubelet's `podPidsLimit` setting, which restricts the number of PIDs per pod.
- **PodDisruptionBudgets** protect against voluntary disruptions but do not protect against resource exhaustion (OOM kills, node failure).

## Study Resources

- [Resource Management for Pods and Containers](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/)
- [Limit Ranges](https://kubernetes.io/docs/concepts/policy/limit-range/)
- [Resource Quotas](https://kubernetes.io/docs/concepts/policy/resource-quotas/)
- [API Priority and Fairness](https://kubernetes.io/docs/concepts/cluster-administration/flow-control/)
- [Pod Priority and Preemption](https://kubernetes.io/docs/concepts/scheduling-eviction/pod-priority-preemption/)
- [Pod Disruption Budgets](https://kubernetes.io/docs/concepts/workloads/pods/disruptions/)
- [Process ID Limits and Reservations](https://kubernetes.io/docs/concepts/policy/pid-limiting/)

## Hands-On Practice

Labs for this topic: [../../labs/04-kubernetes-threat-model/](../../labs/04-kubernetes-threat-model/)
