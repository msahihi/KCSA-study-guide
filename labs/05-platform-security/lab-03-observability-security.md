# Lab 5.3: Observability and Security Monitoring

## Objectives

By the end of this lab you will be able to:

- Enable and configure Kubernetes audit logging on a kind cluster
- Analyze audit log events to detect security-relevant activity
- Set up basic security monitoring using Kubernetes events and pod status
- Review and interpret security-relevant Kubernetes events

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.20+)
- `kubectl` CLI installed (v1.30+)
- Familiarity with the Kubernetes API server and its configuration

## Estimated Time

**35 minutes**

---

## Part 1: Set Up the Lab Environment with Audit Logging

Kubernetes audit logging records all requests to the API server. This is essential for security monitoring, incident investigation, and compliance.

### Step 1 -- Create an audit policy file

The audit policy defines what events are recorded and at what level of detail.

```bash
# Create the audit policy file
mkdir -p /tmp/audit

cat <<'EOF' > /tmp/audit/audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Log all requests to secrets at the Metadata level
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]

  # Log all changes (create, update, delete) to pods at RequestResponse level
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods", "pods/exec", "pods/portforward"]
    verbs: ["create", "update", "patch", "delete"]

  # Log all RBAC changes at RequestResponse level
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]

  # Log all changes to namespaces
  - level: Metadata
    resources:
      - group: ""
        resources: ["namespaces"]

  # Log all ServiceAccount token requests
  - level: Metadata
    resources:
      - group: ""
        resources: ["serviceaccounts/token"]

  # Log node and persistent volume changes
  - level: Metadata
    resources:
      - group: ""
        resources: ["nodes", "persistentvolumes"]

  # Log authentication-related events
  - level: Metadata
    resources:
      - group: "authentication.k8s.io"
        resources: ["tokenreviews"]

  # Log authorization decisions
  - level: Metadata
    resources:
      - group: "authorization.k8s.io"
        resources: ["subjectaccessreviews", "selfsubjectaccessreviews"]

  # Log all other requests at the Metadata level (low-volume catch-all)
  - level: Metadata
    omitStages:
      - "RequestReceived"
EOF
```

### Step 2 -- Create a kind cluster with audit logging enabled

```bash
cat <<'EOF' > /tmp/audit/kind-config.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: audit-lab
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          extraArgs:
            audit-policy-file: /etc/kubernetes/audit/audit-policy.yaml
            audit-log-path: /var/log/kubernetes/audit/audit.log
            audit-log-maxage: "7"
            audit-log-maxbackup: "3"
            audit-log-maxsize: "100"
          extraVolumes:
            - name: audit-policy
              hostPath: /etc/kubernetes/audit
              mountPath: /etc/kubernetes/audit
              readOnly: true
              pathType: DirectoryOrCreate
            - name: audit-log
              hostPath: /var/log/kubernetes/audit
              mountPath: /var/log/kubernetes/audit
              readOnly: false
              pathType: DirectoryOrCreate
    extraMounts:
      - hostPath: /tmp/audit/audit-policy.yaml
        containerPath: /etc/kubernetes/audit/audit-policy.yaml
        readOnly: true
  - role: worker
EOF

kind create cluster --config /tmp/audit/kind-config.yaml
```

**Expected output:**

```
Creating cluster "audit-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
 ✓ Joining worker nodes 🚜
Set kubectl context to "kind-audit-lab"
```

### Step 3 -- Verify audit logging is enabled

```bash
# Check that the API server has the audit flags
kubectl get pods -n kube-system kube-apiserver-audit-lab-control-plane \
  -o jsonpath='{.spec.containers[0].command}' | tr ',' '\n' | grep audit
```

**Expected output:**

```
--audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml
--audit-log-path=/var/log/kubernetes/audit/audit.log
--audit-log-maxage=7
--audit-log-maxbackup=3
--audit-log-maxsize=100
```

```bash
# Verify the audit log file exists
docker exec audit-lab-control-plane ls -la /var/log/kubernetes/audit/
```

**Expected output:**

```
total 12
drwxr-xr-x 2 root root 4096 ... .
drwxr-xr-x 3 root root 4096 ... ..
-rw-r--r-- 1 root root  ... ... audit.log
```

---

## Part 2: Generate and Analyze Audit Log Events

### Exercise 2.1 -- Generate security-relevant events

```bash
# Create a namespace
kubectl create namespace audit-test

# Create a Secret (this should be logged)
kubectl -n audit-test create secret generic db-password \
  --from-literal=password='SuperSecret123'

# Create a ServiceAccount
kubectl -n audit-test create serviceaccount test-sa

# Create a Role and RoleBinding
kubectl -n audit-test create role pod-reader \
  --verb=get,list,watch --resource=pods

kubectl -n audit-test create rolebinding test-sa-pod-reader \
  --role=pod-reader --serviceaccount=audit-test:test-sa

# Create a pod
kubectl -n audit-test run audit-pod --image=busybox:1.36 --command -- sleep 3600
kubectl -n audit-test wait --for=condition=Ready pod/audit-pod --timeout=60s

# Exec into the pod (triggers pods/exec audit event)
kubectl -n audit-test exec audit-pod -- whoami

# Read the secret (triggers secret access audit event)
kubectl -n audit-test get secret db-password -o yaml

# Delete the pod
kubectl -n audit-test delete pod audit-pod
```

### Exercise 2.2 -- View raw audit log entries

```bash
# Read the audit log from the control-plane node
docker exec audit-lab-control-plane tail -20 /var/log/kubernetes/audit/audit.log | \
  python3 -m json.tool | head -60
```

**Expected output (single event example):**

```json
{
    "kind": "Event",
    "apiVersion": "audit.k8s.io/v1",
    "level": "Metadata",
    "auditID": "abc123-def456-...",
    "stage": "ResponseComplete",
    "requestURI": "/api/v1/namespaces/audit-test/secrets",
    "verb": "create",
    "user": {
        "username": "kubernetes-admin",
        "groups": [
            "kubeadm:cluster-admins",
            "system:authenticated"
        ]
    },
    "sourceIPs": [
        "172.18.0.1"
    ],
    "userAgent": "kubectl/v1.30.0 ...",
    "objectRef": {
        "resource": "secrets",
        "namespace": "audit-test",
        "name": "db-password",
        "apiVersion": "v1"
    },
    "responseStatus": {
        "metadata": {},
        "code": 201
    },
    "requestReceivedTimestamp": "...",
    "stageTimestamp": "...",
    "annotations": {
        "authorization.k8s.io/decision": "allow",
        "authorization.k8s.io/reason": ""
    }
}
```

### Exercise 2.3 -- Filter audit logs for security events

```bash
# Find all Secret-related events
docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log | \
  python3 -c "
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        obj = event.get('objectRef', {})
        if obj.get('resource') == 'secrets':
            print(f\"[{event.get('verb', '?')}] {obj.get('namespace','')}/{obj.get('name','')} by {event['user'].get('username','')} - {event.get('responseStatus',{}).get('code','')}\")
    except (json.JSONDecodeError, KeyError):
        pass
" | head -20
```

**Expected output:**

```
[create] audit-test/db-password by kubernetes-admin - 201
[get] audit-test/db-password by kubernetes-admin - 200
```

```bash
# Find all pod/exec events (interactive sessions)
docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log | \
  python3 -c "
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        obj = event.get('objectRef', {})
        if obj.get('resource') == 'pods' and obj.get('subresource') == 'exec':
            user = event['user'].get('username', '?')
            ns = obj.get('namespace', '')
            name = obj.get('name', '')
            verb = event.get('verb', '?')
            code = event.get('responseStatus', {}).get('code', '?')
            print(f'[{verb}] {ns}/{name}/exec by {user} - HTTP {code}')
    except (json.JSONDecodeError, KeyError):
        pass
"
```

**Expected output:**

```
[create] audit-test/audit-pod/exec by kubernetes-admin - HTTP 101
```

```bash
# Find all RBAC changes
docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log | \
  python3 -c "
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        obj = event.get('objectRef', {})
        if obj.get('resource') in ('roles', 'rolebindings', 'clusterroles', 'clusterrolebindings'):
            user = event['user'].get('username', '?')
            verb = event.get('verb', '?')
            resource = obj.get('resource', '')
            name = obj.get('name', '')
            ns = obj.get('namespace', '')
            print(f'[{verb}] {resource}: {ns}/{name} by {user}')
    except (json.JSONDecodeError, KeyError):
        pass
" | head -20
```

**Expected output:**

```
[create] roles: audit-test/pod-reader by kubernetes-admin
[create] rolebindings: audit-test/test-sa-pod-reader by kubernetes-admin
```

### Question 2.1

> Explain the four audit logging levels in Kubernetes: `None`, `Metadata`, `Request`, `RequestResponse`. For each level, describe what data is captured and give an example of when you would use it. Why should you be careful with `RequestResponse` for Secret resources?

---

## Part 3: Set Up Basic Security Monitoring

### Exercise 3.1 -- Monitor Kubernetes events for security indicators

Kubernetes events provide real-time information about cluster activity, including scheduling decisions, image pulls, and errors.

```bash
# Create a namespace for monitoring exercises
kubectl create namespace monitoring-test

# Watch for events in real-time (run in background)
kubectl get events --all-namespaces --watch &
WATCH_PID=$!

# Generate some events
kubectl -n monitoring-test run test-pod --image=busybox:1.36 --command -- sleep 3600
sleep 5

# Stop the event watcher
kill $WATCH_PID 2>/dev/null
```

```bash
# Get all events sorted by timestamp
kubectl get events --all-namespaces --sort-by='.lastTimestamp' | tail -20
```

**Expected output:**

```
NAMESPACE        LAST SEEN   TYPE     REASON      OBJECT                    MESSAGE
monitoring-test  30s         Normal   Scheduled   pod/test-pod              Successfully assigned monitoring-test/test-pod to audit-lab-worker
monitoring-test  28s         Normal   Pulling     pod/test-pod              Pulling image "busybox:1.36"
monitoring-test  25s         Normal   Pulled      pod/test-pod              Successfully pulled image "busybox:1.36"
monitoring-test  25s         Normal   Created     pod/test-pod              Created container test-pod
monitoring-test  24s         Normal   Started     pod/test-pod              Started container test-pod
```

### Exercise 3.2 -- Detect security-relevant events

```bash
# Generate a failed pod (image pull failure -- could indicate compromised registry)
kubectl -n monitoring-test run bad-image --image=nonexistent-registry.example.com/malware:latest 2>/dev/null

# Wait for events to appear
sleep 15

# Find Warning events (potential security issues)
kubectl get events --all-namespaces --field-selector type=Warning --sort-by='.lastTimestamp'
```

**Expected output:**

```
NAMESPACE        LAST SEEN   TYPE      REASON   OBJECT           MESSAGE
monitoring-test  10s         Warning   Failed   pod/bad-image    Error: ErrImagePull
monitoring-test  5s          Warning   Failed   pod/bad-image    Error: ImagePullBackOff
```

```bash
# Detect pods that fail Pod Security Standard checks
kubectl create namespace pss-test
kubectl label namespace pss-test \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted

# Try to create a pod that violates the restricted standard (will warn)
kubectl -n pss-test run warn-test --image=busybox:1.36 --command -- sleep 3600 2>&1
```

**Expected output:**

```
Warning: would violate PodSecurity "restricted:latest": allowPrivilegeEscalation != false
(container "warn-test" must set securityContext.allowPrivilegeEscalation=false), unrestricted
capabilities (container "warn-test" must set securityContext.capabilities.drop=["ALL"]),
runAsNonRoot != true (pod or container "warn-test" must set securityContext.runAsNonRoot=true),
seccompProfile (pod or container "warn-test" must set securityContext.seccompProfile.type to
"RuntimeDefault" or "Localhost")
pod/warn-test created
```

> The `warn` mode shows violations but still allows the pod. These warnings are visible in audit logs and can be used for monitoring.

### Exercise 3.3 -- Create a security event monitoring script

```bash
# Create a script that monitors for security-relevant events
cat <<'SCRIPT' > /tmp/security-monitor.sh
#!/bin/bash
# Security Event Monitor for Kubernetes
# Checks for common security-relevant events and conditions

echo "============================================"
echo "  KUBERNETES SECURITY MONITOR"
echo "  $(date '+%Y-%m-%d %H:%M:%S')"
echo "============================================"

# Check 1: Pods running as root
echo ""
echo "[CHECK 1] Pods running as root (no runAsNonRoot)"
echo "-------------------------------------------"
kubectl get pods --all-namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
count = 0
for pod in data.get('items', []):
    ns = pod['metadata']['namespace']
    name = pod['metadata']['name']
    if ns in ('kube-system', 'kube-public', 'kube-node-lease', 'local-path-storage'):
        continue
    pod_sc = pod.get('spec', {}).get('securityContext', {})
    for c in pod.get('spec', {}).get('containers', []):
        c_sc = c.get('securityContext', {})
        if not pod_sc.get('runAsNonRoot', False) and not c_sc.get('runAsNonRoot', False):
            count += 1
            print(f'  WARNING: {ns}/{name} container {c[\"name\"]} may run as root')
if count == 0:
    print('  OK: No pods found running as root')
else:
    print(f'  TOTAL: {count} container(s) may run as root')
"

# Check 2: Privileged pods
echo ""
echo "[CHECK 2] Privileged pods"
echo "-------------------------------------------"
kubectl get pods --all-namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
count = 0
for pod in data.get('items', []):
    ns = pod['metadata']['namespace']
    name = pod['metadata']['name']
    if ns in ('kube-system', 'kube-public', 'kube-node-lease', 'local-path-storage'):
        continue
    for c in pod.get('spec', {}).get('containers', []):
        sc = c.get('securityContext', {})
        if sc.get('privileged', False):
            count += 1
            print(f'  CRITICAL: {ns}/{name} container {c[\"name\"]} is privileged')
if count == 0:
    print('  OK: No privileged pods found')
else:
    print(f'  TOTAL: {count} privileged container(s) found')
"

# Check 3: Pods with host namespaces
echo ""
echo "[CHECK 3] Pods with host namespace access"
echo "-------------------------------------------"
kubectl get pods --all-namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
count = 0
for pod in data.get('items', []):
    ns = pod['metadata']['namespace']
    name = pod['metadata']['name']
    if ns in ('kube-system', 'kube-public', 'kube-node-lease', 'local-path-storage'):
        continue
    spec = pod.get('spec', {})
    issues = []
    if spec.get('hostPID', False): issues.append('hostPID')
    if spec.get('hostNetwork', False): issues.append('hostNetwork')
    if spec.get('hostIPC', False): issues.append('hostIPC')
    if issues:
        count += 1
        print(f'  WARNING: {ns}/{name} uses {", ".join(issues)}')
if count == 0:
    print('  OK: No pods with host namespace access')
else:
    print(f'  TOTAL: {count} pod(s) with host namespace access')
"

# Check 4: Warning events in the last hour
echo ""
echo "[CHECK 4] Recent warning events"
echo "-------------------------------------------"
WARNINGS=$(kubectl get events --all-namespaces --field-selector type=Warning --sort-by='.lastTimestamp' 2>/dev/null | tail -10)
if [ -z "$WARNINGS" ] || [ "$WARNINGS" = "No resources found" ]; then
    echo "  OK: No recent warning events"
else
    echo "$WARNINGS" | while read line; do echo "  $line"; done
fi

# Check 5: Pods without resource limits
echo ""
echo "[CHECK 5] Pods without resource limits"
echo "-------------------------------------------"
kubectl get pods --all-namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
count = 0
for pod in data.get('items', []):
    ns = pod['metadata']['namespace']
    name = pod['metadata']['name']
    if ns in ('kube-system', 'kube-public', 'kube-node-lease', 'local-path-storage'):
        continue
    for c in pod.get('spec', {}).get('containers', []):
        resources = c.get('resources', {})
        if not resources.get('limits'):
            count += 1
            print(f'  WARNING: {ns}/{name} container {c[\"name\"]} has no resource limits')
if count == 0:
    print('  OK: All pods have resource limits')
else:
    print(f'  TOTAL: {count} container(s) without resource limits')
"

# Check 6: Namespaces without Pod Security Standards
echo ""
echo "[CHECK 6] Namespaces without Pod Security Standards"
echo "-------------------------------------------"
kubectl get namespaces -o json | python3 -c "
import sys, json
data = json.load(sys.stdin)
count = 0
skip = {'kube-system', 'kube-public', 'kube-node-lease', 'local-path-storage', 'default'}
for ns in data.get('items', []):
    name = ns['metadata']['name']
    if name in skip:
        continue
    labels = ns['metadata'].get('labels', {})
    if 'pod-security.kubernetes.io/enforce' not in labels:
        count += 1
        print(f'  WARNING: {name} has no Pod Security Standard enforced')
if count == 0:
    print('  OK: All namespaces have Pod Security Standards')
else:
    print(f'  TOTAL: {count} namespace(s) without Pod Security Standards')
"

echo ""
echo "============================================"
echo "  SCAN COMPLETE"
echo "============================================"
SCRIPT

chmod +x /tmp/security-monitor.sh
```

```bash
# Run the security monitor
bash /tmp/security-monitor.sh
```

**Expected output:**

```
============================================
  KUBERNETES SECURITY MONITOR
  2024-01-15 10:30:00
============================================

[CHECK 1] Pods running as root (no runAsNonRoot)
-------------------------------------------
  WARNING: monitoring-test/test-pod container test-pod may run as root
  WARNING: pss-test/warn-test container warn-test may run as root
  TOTAL: 2 container(s) may run as root

[CHECK 2] Privileged pods
-------------------------------------------
  OK: No privileged pods found

[CHECK 3] Pods with host namespace access
-------------------------------------------
  OK: No pods with host namespace access

[CHECK 4] Recent warning events
-------------------------------------------
  monitoring-test  5m  Warning  Failed  pod/bad-image  Error: ImagePullBackOff

[CHECK 5] Pods without resource limits
-------------------------------------------
  WARNING: monitoring-test/test-pod container test-pod has no resource limits
  WARNING: pss-test/warn-test container warn-test has no resource limits
  TOTAL: 2 container(s) without resource limits

[CHECK 6] Namespaces without Pod Security Standards
-------------------------------------------
  WARNING: monitoring-test has no Pod Security Standard enforced
  WARNING: audit-test has no Pod Security Standard enforced
  TOTAL: 2 namespace(s) without Pod Security Standards

============================================
  SCAN COMPLETE
============================================
```

---

## Part 4: Review Security-Relevant Kubernetes Events

### Exercise 4.1 -- Investigate failed authentications in audit logs

```bash
# Check for authentication failures in the audit log
docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log | \
  python3 -c "
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        code = event.get('responseStatus', {}).get('code', 0)
        if code in (401, 403):
            user = event.get('user', {}).get('username', '?')
            verb = event.get('verb', '?')
            obj = event.get('objectRef', {})
            resource = obj.get('resource', '?')
            ns = obj.get('namespace', '')
            uri = event.get('requestURI', '')
            print(f'[HTTP {code}] {verb} {resource} in {ns} by {user}')
            print(f'  URI: {uri}')
    except (json.JSONDecodeError, KeyError):
        pass
" | head -30
```

### Exercise 4.2 -- Detect suspicious patterns in audit logs

```bash
# Detect bulk secret reads (potential credential harvesting)
docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log | \
  python3 -c "
import sys, json
from collections import Counter
secret_readers = Counter()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        obj = event.get('objectRef', {})
        if obj.get('resource') == 'secrets' and event.get('verb') in ('get', 'list'):
            user = event.get('user', {}).get('username', '?')
            secret_readers[user] += 1
    except (json.JSONDecodeError, KeyError):
        pass
print('Secret read counts by user:')
for user, count in secret_readers.most_common(10):
    flag = ' [SUSPICIOUS]' if count > 5 else ''
    print(f'  {user}: {count} reads{flag}')
"
```

**Expected output:**

```
Secret read counts by user:
  system:apiserver: 12 reads [SUSPICIOUS]
  kubernetes-admin: 3 reads
  system:kube-controller-manager: 2 reads
```

### Exercise 4.3 -- Count audit events by type

```bash
# Summarize audit events by verb and resource
docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log | \
  python3 -c "
import sys, json
from collections import Counter
events = Counter()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
        verb = event.get('verb', '?')
        obj = event.get('objectRef', {})
        resource = obj.get('resource', 'non-resource')
        events[f'{verb} {resource}'] += 1
    except (json.JSONDecodeError, KeyError):
        pass
print('Top 15 audit event types:')
for event_type, count in events.most_common(15):
    print(f'  {event_type}: {count}')
"
```

**Expected output:**

```
Top 15 audit event types:
  watch configmaps: 45
  list pods: 30
  get nodes: 25
  watch pods: 20
  create pods: 8
  get secrets: 5
  create secrets: 2
  create rolebindings: 1
  create roles: 1
  ...
```

### Question 4.1

> Design an alerting rule set for a production Kubernetes cluster. For each of the following scenarios, define:
>
> 1. What to detect (the event pattern)
> 2. The severity level (Critical, High, Medium, Low)
> 3. The recommended response action
>
> Scenarios:
>
> - A user lists all secrets in a namespace
> - A new ClusterRoleBinding grants cluster-admin
> - A pod exec session is initiated
> - Multiple 403 (Forbidden) responses from a single source IP
> - A ServiceAccount token is created outside of normal automation

---

## Challenge Exercise

### Create Alerting Rules for Security Events

Build a comprehensive security alerting system that:

1. Monitors the audit log in real-time (or near real-time by polling)
2. Detects the following security events:
   - Secret access from unusual service accounts
   - ClusterRoleBinding creation or modification
   - Pod exec sessions in production namespaces
   - Bulk API operations (more than 50 requests in 1 minute from one user)
   - Failed authentication attempts (401 responses)
3. Categorizes each alert by severity
4. Outputs structured alert messages

<details>
<summary>Hint</summary>

Create a Python script that tails the audit log and applies pattern matching rules. Use a sliding window for rate-based detections. Structure your alerts as JSON for easy integration with alerting systems.

Key patterns to match:

```python
# Secret access
if resource == 'secrets' and verb in ('get', 'list') and user not in trusted_users

# ClusterRoleBinding changes
if resource == 'clusterrolebindings' and verb in ('create', 'update', 'patch')

# Pod exec
if resource == 'pods' and subresource == 'exec'
```

</details>

<details>
<summary>Solution</summary>

```bash
# Create the alerting script
cat <<'ALERTSCRIPT' > /tmp/audit-alerter.sh
#!/bin/bash
# Kubernetes Audit Log Security Alerter
# Processes the audit log and generates security alerts

AUDIT_LOG_CMD="docker exec audit-lab-control-plane cat /var/log/kubernetes/audit/audit.log"

echo "============================================"
echo "  KUBERNETES SECURITY ALERT REPORT"
echo "  $(date '+%Y-%m-%d %H:%M:%S')"
echo "============================================"

$AUDIT_LOG_CMD | python3 -c "
import sys, json
from collections import Counter, defaultdict
from datetime import datetime

alerts = []
user_request_count = Counter()
user_403_count = Counter()
trusted_system_users = {
    'system:apiserver', 'system:kube-controller-manager',
    'system:kube-scheduler', 'system:kube-proxy',
    'system:node:audit-lab-control-plane',
    'system:node:audit-lab-worker'
}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue

    user = event.get('user', {}).get('username', '?')
    verb = event.get('verb', '?')
    obj = event.get('objectRef', {})
    resource = obj.get('resource', '')
    subresource = obj.get('subresource', '')
    ns = obj.get('namespace', '')
    name = obj.get('name', '')
    code = event.get('responseStatus', {}).get('code', 0)
    timestamp = event.get('requestReceivedTimestamp', '')

    # Count requests per user
    user_request_count[user] += 1

    # Rule 1: Secret access from non-system accounts
    if resource == 'secrets' and verb in ('get', 'list') and user not in trusted_system_users:
        alerts.append({
            'severity': 'MEDIUM',
            'rule': 'Secret Access',
            'message': f'{user} accessed secrets ({verb}) in {ns}/{name}',
            'timestamp': timestamp
        })

    # Rule 2: ClusterRoleBinding changes
    if resource == 'clusterrolebindings' and verb in ('create', 'update', 'patch', 'delete'):
        alerts.append({
            'severity': 'HIGH',
            'rule': 'RBAC Change',
            'message': f'{user} {verb}d ClusterRoleBinding {name}',
            'timestamp': timestamp
        })

    # Rule 3: RoleBinding changes
    if resource in ('roles', 'rolebindings') and verb in ('create', 'update', 'patch', 'delete'):
        alerts.append({
            'severity': 'MEDIUM',
            'rule': 'RBAC Change',
            'message': f'{user} {verb}d {resource} {ns}/{name}',
            'timestamp': timestamp
        })

    # Rule 4: Pod exec sessions
    if resource == 'pods' and subresource == 'exec':
        alerts.append({
            'severity': 'HIGH',
            'rule': 'Pod Exec Session',
            'message': f'{user} executed command in pod {ns}/{name}',
            'timestamp': timestamp
        })

    # Rule 5: 401/403 responses
    if code == 401:
        alerts.append({
            'severity': 'HIGH',
            'rule': 'Authentication Failure',
            'message': f'401 Unauthorized for {user} on {verb} {resource}',
            'timestamp': timestamp
        })
    if code == 403:
        user_403_count[user] += 1
        alerts.append({
            'severity': 'MEDIUM',
            'rule': 'Authorization Failure',
            'message': f'403 Forbidden for {user} on {verb} {resource} in {ns}',
            'timestamp': timestamp
        })

    # Rule 6: Namespace deletion
    if resource == 'namespaces' and verb == 'delete':
        alerts.append({
            'severity': 'CRITICAL',
            'rule': 'Namespace Deletion',
            'message': f'{user} deleted namespace {name}',
            'timestamp': timestamp
        })

# Rule 7: Bulk operations (more than 50 requests from one user)
for user, count in user_request_count.most_common():
    if count > 50 and user not in trusted_system_users:
        alerts.append({
            'severity': 'MEDIUM',
            'rule': 'Bulk API Operations',
            'message': f'{user} made {count} API requests (potential enumeration)',
            'timestamp': 'aggregate'
        })

# Rule 8: Multiple 403s from one user
for user, count in user_403_count.most_common():
    if count > 3:
        alerts.append({
            'severity': 'HIGH',
            'rule': 'Repeated Authorization Failures',
            'message': f'{user} received {count} 403 responses (potential privilege probing)',
            'timestamp': 'aggregate'
        })

# Output alerts grouped by severity
severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
for sev in severity_order:
    sev_alerts = [a for a in alerts if a['severity'] == sev]
    if sev_alerts:
        print(f'')
        print(f'[{sev}] -- {len(sev_alerts)} alert(s)')
        print('-' * 50)
        for a in sev_alerts:
            print(f'  Rule: {a[\"rule\"]}')
            print(f'  Message: {a[\"message\"]}')
            print(f'  Time: {a[\"timestamp\"]}')
            print()

# Summary
print('============================================')
print('SUMMARY')
print('============================================')
for sev in severity_order:
    count = len([a for a in alerts if a['severity'] == sev])
    if count > 0:
        print(f'  {sev}: {count}')
print(f'  TOTAL: {len(alerts)} alerts')
"
ALERTSCRIPT

chmod +x /tmp/audit-alerter.sh
```

```bash
# Run the alerter
bash /tmp/audit-alerter.sh
```

**Expected output:**

```
============================================
  KUBERNETES SECURITY ALERT REPORT
  2024-01-15 10:45:00
============================================

[HIGH] -- 3 alert(s)
--------------------------------------------------
  Rule: Pod Exec Session
  Message: kubernetes-admin executed command in pod audit-test/audit-pod
  Time: 2024-01-15T10:35:00.000000Z

  Rule: RBAC Change
  Message: kubernetes-admin created ClusterRoleBinding ...
  Time: ...

[MEDIUM] -- 4 alert(s)
--------------------------------------------------
  Rule: Secret Access
  Message: kubernetes-admin accessed secrets (create) in audit-test/db-password
  Time: ...

  Rule: Secret Access
  Message: kubernetes-admin accessed secrets (get) in audit-test/db-password
  Time: ...

  Rule: RBAC Change
  Message: kubernetes-admin created roles audit-test/pod-reader
  Time: ...

  Rule: RBAC Change
  Message: kubernetes-admin created rolebindings audit-test/test-sa-pod-reader
  Time: ...

============================================
SUMMARY
============================================
  HIGH: 3
  MEDIUM: 4
  TOTAL: 7 alerts
```

</details>

---

## Cleanup

```bash
# Delete the kind cluster
kind delete cluster --name audit-lab

# Clean up temporary files
rm -rf /tmp/audit /tmp/security-monitor.sh /tmp/audit-alerter.sh /tmp/insecure-deployment.yaml
```

**Expected output:**

```
Deleting cluster "audit-lab" ...
Deleted nodes: ["audit-lab-control-plane" "audit-lab-worker"]
```

---

## Summary

In this lab you learned how to:

- **Enable Kubernetes audit logging** by configuring the API server with an audit policy file and log output, understanding the four audit levels (None, Metadata, Request, RequestResponse)
- **Analyze audit log events** by filtering for security-relevant activities such as Secret access, pod exec sessions, RBAC changes, and authentication failures
- **Set up basic security monitoring** by creating scripts that check for common security misconfigurations including root containers, privileged pods, missing resource limits, and namespaces without Pod Security Standards
- **Review security-relevant events** by examining Kubernetes events for Warning types, Pod Security Standard violations, and image pull failures

Key takeaways for the KCSA exam:

- **Audit logging** is essential for security monitoring, incident investigation, and compliance -- it must be explicitly enabled on the API server
- **Audit policy design** should balance verbosity with storage costs -- use `RequestResponse` for sensitive resources like Secrets and RBAC, and `Metadata` for general activity
- **Event monitoring** provides real-time visibility into cluster operations and can reveal security issues such as failed deployments, resource conflicts, and policy violations
- **Automated analysis** of audit logs and events is necessary at scale -- manual review does not work for production clusters with thousands of events per hour
