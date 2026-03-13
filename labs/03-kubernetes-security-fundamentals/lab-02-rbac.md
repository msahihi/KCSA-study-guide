# Lab 02: Role-Based Access Control (RBAC)

## Objectives

By the end of this lab, you will be able to:

- Create ServiceAccounts, Roles, and RoleBindings for namespace-scoped access
- Test permissions using `kubectl auth can-i` and impersonation
- Create ClusterRoles and ClusterRoleBindings for cluster-wide access
- Implement least-privilege access for a CI/CD service account
- Audit RBAC configurations to find overly permissive roles

## Prerequisites

- Docker installed and running
- `kind` CLI installed (v0.23.x or later)
- `kubectl` CLI installed (v1.30.x)
- Basic understanding of Kubernetes RBAC concepts

## Estimated Time

50 minutes

---

## Part 1: Setting Up the Lab Environment

### Exercise 1.1: Create a kind Cluster

```bash
kind create cluster --name rbac-lab --image kindest/node:v1.30.0
```

**Expected Output:**

```
Creating cluster "rbac-lab" ...
 ✓ Ensuring node image (kindest/node:v1.30.0) 🖼
 ✓ Preparing nodes 📦
 ✓ Writing configuration 📜
 ✓ Starting control-plane 🕹️
 ✓ Installing CNI 🔌
 ✓ Installing StorageClass 💾
Set kubectl context to "kind-rbac-lab"
```

### Exercise 1.2: Create Namespaces for the Lab

```bash
kubectl create namespace development
kubectl create namespace staging
kubectl create namespace production
```

---

## Part 2: ServiceAccounts, Roles, and RoleBindings

### Exercise 2.1: Create ServiceAccounts

```bash
# Create service accounts for different roles
kubectl create serviceaccount developer -n development
kubectl create serviceaccount qa-tester -n staging
kubectl create serviceaccount deployer -n production

echo "=== ServiceAccounts created ==="
kubectl get serviceaccounts -n development
kubectl get serviceaccounts -n staging
kubectl get serviceaccounts -n production
```

**Expected Output:**

```
=== ServiceAccounts created ===
NAME        SECRETS   AGE
default     0         30s
developer   0         5s

NAME        SECRETS   AGE
default     0         30s
qa-tester   0         5s

NAME        SECRETS   AGE
default     0         30s
deployer    0         5s
```

### Exercise 2.2: Create a Role for Developers

```bash
# Create a Role that allows developers to manage pods and view logs
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: developer-role
  namespace: development
rules:
- apiGroups: [""]
  resources: ["pods", "pods/log", "pods/exec"]
  verbs: ["get", "list", "watch", "create", "update", "delete"]
- apiGroups: [""]
  resources: ["services", "configmaps"]
  verbs: ["get", "list", "watch", "create", "update"]
- apiGroups: ["apps"]
  resources: ["deployments", "replicasets"]
  verbs: ["get", "list", "watch", "create", "update", "delete"]
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list"]
EOF

echo "Developer Role created"
kubectl describe role developer-role -n development
```

**Expected Output:**

```
Developer Role created
Name:         developer-role
Namespace:    development
Labels:       <none>
Annotations:  <none>
PolicyRule:
  Resources               Non-Resource URLs  Resource Names  Verbs
  ---------               -----------------  --------------  -----
  pods/exec               []                 []              [get list watch create update delete]
  pods/log                []                 []              [get list watch create update delete]
  pods                    []                 []              [get list watch create update delete]
  configmaps              []                 []              [get list watch create update]
  services                []                 []              [get list watch create update]
  secrets                 []                 []              [get list]
  deployments.apps        []                 []              [get list watch create update delete]
  replicasets.apps        []                 []              [get list watch create update delete]
```

### Exercise 2.3: Create a RoleBinding

```bash
# Bind the developer-role to the developer ServiceAccount
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developer-binding
  namespace: development
subjects:
- kind: ServiceAccount
  name: developer
  namespace: development
roleRef:
  kind: Role
  name: developer-role
  apiGroup: rbac.authorization.k8s.io
EOF

echo "RoleBinding created"
kubectl describe rolebinding developer-binding -n development
```

**Expected Output:**

```
RoleBinding created
Name:         developer-binding
Namespace:    development
Labels:       <none>
Annotations:  <none>
Role:
  Kind:  Role
  Name:  developer-role
Subjects:
  Kind            Name       Namespace
  ----            ----       ---------
  ServiceAccount  developer  development
```

### Exercise 2.4: Test Permissions with kubectl auth can-i

```bash
echo "=== Testing developer permissions in the development namespace ==="
echo ""

echo "Can list pods in development?"
kubectl auth can-i list pods -n development --as=system:serviceaccount:development:developer

echo "Can create deployments in development?"
kubectl auth can-i create deployments -n development --as=system:serviceaccount:development:developer

echo "Can delete secrets in development?"
kubectl auth can-i delete secrets -n development --as=system:serviceaccount:development:developer

echo "Can list pods in production?"
kubectl auth can-i list pods -n production --as=system:serviceaccount:development:developer

echo "Can create namespaces?"
kubectl auth can-i create namespaces --as=system:serviceaccount:development:developer

echo "Can get nodes?"
kubectl auth can-i get nodes --as=system:serviceaccount:development:developer
```

**Expected Output:**

```
=== Testing developer permissions in the development namespace ===

Can list pods in development?
yes
Can create deployments in development?
yes
Can delete secrets in development?
no
Can list pods in production?
no
Can create namespaces?
no
Can get nodes?
no
```

> **Key observation:** The developer can work with pods and deployments in the `development` namespace but cannot access other namespaces or cluster-scoped resources. They can read secrets but not delete them.

### Exercise 2.5: Test Actual Operations with Impersonation

```bash
# Create a pod as the developer (using impersonation)
kubectl run dev-test --image=nginx:1.27-alpine -n development \
  --as=system:serviceaccount:development:developer

# Verify the pod was created
kubectl get pods -n development \
  --as=system:serviceaccount:development:developer

# Try to create a pod in production (should fail)
kubectl run prod-test --image=nginx:1.27-alpine -n production \
  --as=system:serviceaccount:development:developer 2>&1
```

**Expected Output:**

```
pod/dev-test created

NAME       READY   STATUS    RESTARTS   AGE
dev-test   1/1     Running   0          5s

Error from server (Forbidden): pods is forbidden: User
"system:serviceaccount:development:developer" cannot create resource "pods"
in API group "" in the namespace "production"
```

---

## Part 3: ClusterRoles and ClusterRoleBindings

### Exercise 3.1: Create a ClusterRole for Read-Only Access

```bash
# Create a ClusterRole that grants read-only access to common resources
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cluster-viewer
rules:
- apiGroups: [""]
  resources: ["namespaces", "pods", "services", "configmaps", "events"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["apps"]
  resources: ["deployments", "replicasets", "daemonsets", "statefulsets"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["networking.k8s.io"]
  resources: ["networkpolicies", "ingresses"]
  verbs: ["get", "list", "watch"]
EOF

echo "ClusterRole 'cluster-viewer' created"
```

### Exercise 3.2: Bind the ClusterRole

```bash
# Create a ServiceAccount for a monitoring tool
kubectl create serviceaccount monitoring-sa -n default

# Bind the cluster-viewer ClusterRole to the monitoring SA
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: monitoring-viewer-binding
subjects:
- kind: ServiceAccount
  name: monitoring-sa
  namespace: default
roleRef:
  kind: ClusterRole
  name: cluster-viewer
  apiGroup: rbac.authorization.k8s.io
EOF

echo "ClusterRoleBinding created"
```

### Exercise 3.3: Test ClusterRole Permissions

```bash
echo "=== Testing cluster-viewer permissions ==="
echo ""

# Can view across all namespaces
echo "Can list pods in development?"
kubectl auth can-i list pods -n development --as=system:serviceaccount:default:monitoring-sa

echo "Can list pods in production?"
kubectl auth can-i list pods -n production --as=system:serviceaccount:default:monitoring-sa

echo "Can list namespaces?"
kubectl auth can-i list namespaces --as=system:serviceaccount:default:monitoring-sa

echo "Can list nodes?"
kubectl auth can-i list nodes --as=system:serviceaccount:default:monitoring-sa

# Cannot modify anything
echo ""
echo "Can create pods in development?"
kubectl auth can-i create pods -n development --as=system:serviceaccount:default:monitoring-sa

echo "Can delete deployments in production?"
kubectl auth can-i delete deployments -n production --as=system:serviceaccount:default:monitoring-sa

echo "Can read secrets?"
kubectl auth can-i get secrets -n default --as=system:serviceaccount:default:monitoring-sa
```

**Expected Output:**

```
=== Testing cluster-viewer permissions ===

Can list pods in development?
yes
Can list pods in production?
yes
Can list namespaces?
yes
Can list nodes?
no

Can create pods in development?
no
Can delete deployments in production?
no
Can read secrets?
no
```

> **Note:** The ClusterRole `cluster-viewer` intentionally excludes `secrets` and `nodes` from the read-only access. Secrets contain sensitive data, and node information can reveal infrastructure details.

### Exercise 3.4: Using a ClusterRole with a RoleBinding (Namespace-Scoped)

```bash
# A ClusterRole can be bound at the namespace level with a RoleBinding
# This gives the same permissions but only in a specific namespace
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: qa-viewer-binding
  namespace: staging
subjects:
- kind: ServiceAccount
  name: qa-tester
  namespace: staging
roleRef:
  kind: ClusterRole
  name: cluster-viewer
  apiGroup: rbac.authorization.k8s.io
EOF

echo "=== Testing qa-tester with ClusterRole bound via RoleBinding ==="
echo ""

echo "Can list pods in staging?"
kubectl auth can-i list pods -n staging --as=system:serviceaccount:staging:qa-tester

echo "Can list pods in production?"
kubectl auth can-i list pods -n production --as=system:serviceaccount:staging:qa-tester
```

**Expected Output:**

```
=== Testing qa-tester with ClusterRole bound via RoleBinding ===

Can list pods in staging?
yes
Can list pods in production?
no
```

> **Key insight:** Binding a ClusterRole with a RoleBinding restricts its permissions to the specific namespace. This is a common pattern to reuse ClusterRoles across namespaces without granting cluster-wide access.

---

## Part 4: CI/CD Service Account with Least Privilege

### Exercise 4.1: Design the CI/CD Service Account

```bash
echo "=== CI/CD Pipeline Requirements ==="
echo ""
echo "The CI/CD pipeline needs to:"
echo "1. Create and update Deployments in production"
echo "2. Create and update Services in production"
echo "3. Create and update ConfigMaps in production"
echo "4. Read Secrets in production (for image pull secrets)"
echo "5. Watch pod status to verify deployments"
echo "6. NOT delete any resources"
echo "7. NOT access other namespaces"
echo "8. NOT modify RBAC resources"
echo "9. NOT access nodes or cluster-level resources"
```

### Exercise 4.2: Create the CI/CD Role

```bash
# Create a tightly scoped Role for the CI/CD pipeline
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: cicd-deployer
  namespace: production
rules:
# Can manage deployments
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
# Can manage services
- apiGroups: [""]
  resources: ["services"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
# Can manage configmaps
- apiGroups: [""]
  resources: ["configmaps"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
# Can read secrets (for image pull secrets)
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list"]
# Can watch pods and replicasets (for deployment status)
- apiGroups: [""]
  resources: ["pods", "pods/log"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["apps"]
  resources: ["replicasets"]
  verbs: ["get", "list", "watch"]
# Can read events (for troubleshooting)
- apiGroups: [""]
  resources: ["events"]
  verbs: ["get", "list", "watch"]
EOF

echo "CI/CD Role created"
```

### Exercise 4.3: Bind the Role to the Deployer ServiceAccount

```bash
cat <<'EOF' | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cicd-deployer-binding
  namespace: production
subjects:
- kind: ServiceAccount
  name: deployer
  namespace: production
roleRef:
  kind: Role
  name: cicd-deployer
  apiGroup: rbac.authorization.k8s.io
EOF

echo "RoleBinding created"
```

### Exercise 4.4: Test CI/CD Permissions Comprehensively

```bash
echo "=== CI/CD Permission Matrix ==="
echo ""
printf "%-45s %s\n" "ACTION" "ALLOWED"
echo "-----------------------------------------------------------"

# Allowed operations
for action in \
  "create deployments.apps -n production" \
  "update deployments.apps -n production" \
  "patch deployments.apps -n production" \
  "get deployments.apps -n production" \
  "create services -n production" \
  "update configmaps -n production" \
  "get secrets -n production" \
  "list pods -n production" \
  "get events -n production"; do
  result=$(kubectl auth can-i $action --as=system:serviceaccount:production:deployer 2>&1)
  printf "%-45s %s\n" "$action" "$result"
done

echo ""
echo "--- Operations that should be DENIED ---"

for action in \
  "delete deployments.apps -n production" \
  "create secrets -n production" \
  "delete pods -n production" \
  "create pods -n production" \
  "list pods -n development" \
  "create namespaces" \
  "get nodes" \
  "create clusterroles" \
  "create rolebindings -n production"; do
  result=$(kubectl auth can-i $action --as=system:serviceaccount:production:deployer 2>&1)
  printf "%-45s %s\n" "$action" "$result"
done
```

**Expected Output:**

```
=== CI/CD Permission Matrix ===

ACTION                                        ALLOWED
-----------------------------------------------------------
create deployments.apps -n production         yes
update deployments.apps -n production         yes
patch deployments.apps -n production          yes
get deployments.apps -n production            yes
create services -n production                 yes
update configmaps -n production               yes
get secrets -n production                     yes
list pods -n production                       yes
get events -n production                      yes

--- Operations that should be DENIED ---
delete deployments.apps -n production         no
create secrets -n production                  no
delete pods -n production                     no
create pods -n production                     no
list pods -n development                      no
create namespaces                             no
get nodes                                     no
create clusterroles                           no
create rolebindings -n production             no
```

### Exercise 4.5: Simulate a CI/CD Deployment

```bash
# Simulate what the CI/CD pipeline would do
echo "=== Simulating CI/CD Deployment ==="
echo ""

# Step 1: Create a deployment
echo "Step 1: Creating deployment..."
cat <<'EOF' | kubectl apply --as=system:serviceaccount:production:deployer -f -
apiVersion: apps/v1
kind: Deployment
metadata:
  name: webapp
  namespace: production
spec:
  replicas: 2
  selector:
    matchLabels:
      app: webapp
  template:
    metadata:
      labels:
        app: webapp
    spec:
      containers:
      - name: web
        image: nginx:1.27-alpine
        ports:
        - containerPort: 80
EOF

# Step 2: Create a service
echo "Step 2: Creating service..."
cat <<'EOF' | kubectl apply --as=system:serviceaccount:production:deployer -f -
apiVersion: v1
kind: Service
metadata:
  name: webapp-svc
  namespace: production
spec:
  selector:
    app: webapp
  ports:
  - port: 80
    targetPort: 80
EOF

# Step 3: Check deployment status
echo "Step 3: Checking status..."
kubectl get deployment webapp -n production --as=system:serviceaccount:production:deployer
kubectl get pods -n production --as=system:serviceaccount:production:deployer

# Step 4: Try to delete (should fail)
echo ""
echo "Step 4: Attempting delete (should fail)..."
kubectl delete deployment webapp -n production --as=system:serviceaccount:production:deployer 2>&1
```

**Expected Output:**

```
=== Simulating CI/CD Deployment ===

Step 1: Creating deployment...
deployment.apps/webapp created
Step 2: Creating service...
service/webapp-svc created
Step 3: Checking status...
NAME     READY   UP-TO-DATE   AVAILABLE   AGE
webapp   2/2     2            2           5s
NAME                      READY   STATUS    RESTARTS   AGE
webapp-xxxxxxxxx-xxxxx    1/1     Running   0          5s
webapp-xxxxxxxxx-yyyyy    1/1     Running   0          5s

Step 4: Attempting delete (should fail)...
Error from server (Forbidden): deployments.apps "webapp" is forbidden: User
"system:serviceaccount:production:deployer" cannot delete resource "deployments"
in API group "apps" in the namespace "production"
```

> **Question:** Why does the CI/CD role exclude `delete` permissions?
>
> *Hint: If a CI/CD pipeline is compromised, the attacker could delete production workloads. By removing delete permissions, even a compromised pipeline cannot destroy resources.*

---

## Part 5: Listing All Permissions for a Subject

### Exercise 5.1: List All Permissions

```bash
# List all permissions for the developer service account
echo "=== All permissions for developer SA ==="
kubectl auth can-i --list --as=system:serviceaccount:development:developer -n development
```

**Expected Output:**

```
=== All permissions for developer SA ===
Resources                                       Non-Resource URLs   Resource Names   Verbs
selfsubjectaccessreviews.authorization.k8s.io   []                  []               [create]
selfsubjectrulesreviews.authorization.k8s.io    []                  []               [create]
pods                                            []                  []               [get list watch create update delete]
pods/exec                                       []                  []               [get list watch create update delete]
pods/log                                        []                  []               [get list watch create update delete]
configmaps                                      []                  []               [get list watch create update]
services                                        []                  []               [get list watch create update]
secrets                                         []                  []               [get list]
deployments.apps                                []                  []               [get list watch create update delete]
replicasets.apps                                []                  []               [get list watch create update delete]
...
```

### Exercise 5.2: Check Default ServiceAccount Permissions

```bash
# The default service account in each namespace should have minimal permissions
echo "=== Default SA permissions in production ==="
kubectl auth can-i --list --as=system:serviceaccount:production:default -n production
```

**Expected Output:**

```
=== Default SA permissions in production ===
Resources                                       Non-Resource URLs   Resource Names   Verbs
selfsubjectaccessreviews.authorization.k8s.io   []                  []               [create]
selfsubjectrulesreviews.authorization.k8s.io    []                  []               [create]
                                                [/api/*]            []               [get]
                                                [/api]              []               [get]
                                                [/apis/*]           []               [get]
                                                [/apis]             []               [get]
                                                [/healthz]          []               [get]
                                                [/livez]            []               [get]
                                                [/openapi/*]        []               [get]
                                                [/openapi]          []               [get]
                                                [/readyz]           []               [get]
                                                [/version/]         []               [get]
                                                [/version]          []               [get]
```

> **Best practice:** The default service account should have no additional permissions. Always create dedicated service accounts for workloads that need API access.

---

## Part 6: Aggregated ClusterRoles

### Exercise 6.1: Understanding Built-in Aggregated Roles

```bash
# The built-in 'admin', 'edit', and 'view' ClusterRoles use aggregation
echo "=== Built-in Aggregated ClusterRoles ==="
echo ""

echo "--- view ClusterRole aggregation labels ---"
kubectl get clusterrole view -o jsonpath='{.aggregationRule}' | python3 -m json.tool

echo ""
echo "--- Number of rules in each built-in role ---"
for role in view edit admin cluster-admin; do
  count=$(kubectl get clusterrole $role -o jsonpath='{.rules}' | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo "N/A")
  echo "  $role: $count rules"
done
```

**Expected Output:**

```
=== Built-in Aggregated ClusterRoles ===

--- view ClusterRole aggregation labels ---
{
    "clusterRoleSelectors": [
        {
            "matchLabels": {
                "rbac.authorization.k8s.io/aggregate-to-view": "true"
            }
        }
    ]
}

--- Number of rules in each built-in role ---
  view: 18 rules
  edit: 22 rules
  admin: 24 rules
  cluster-admin: 1 rules
```

---

## Challenge Exercise

### RBAC Audit - Find Overly Permissive Roles

Create a script that audits RBAC configurations to find potential security issues.

```bash
cat <<'SCRIPT' > /tmp/rbac-audit.sh
#!/bin/bash
echo "============================================"
echo "  RBAC Security Audit"
echo "============================================"
echo ""

ISSUES=0

# Check 1: Find ClusterRoleBindings that grant cluster-admin
echo "=== Check 1: ClusterRoleBindings granting cluster-admin ==="
ADMIN_BINDINGS=$(kubectl get clusterrolebindings -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for binding in data.get('items', []):
    ref = binding.get('roleRef', {})
    if ref.get('name') == 'cluster-admin':
        name = binding['metadata']['name']
        subjects = binding.get('subjects', [])
        for s in subjects:
            kind = s.get('kind', '')
            sname = s.get('name', '')
            ns = s.get('namespace', '')
            print(f'  Binding: {name} -> {kind}/{sname} (ns: {ns})')
")
if [ -n "$ADMIN_BINDINGS" ]; then
  echo "$ADMIN_BINDINGS"
  ISSUES=$((ISSUES + 1))
else
  echo "  [PASS] No custom cluster-admin bindings found"
fi
echo ""

# Check 2: Find Roles/ClusterRoles with wildcard permissions
echo "=== Check 2: Roles with wildcard (*) permissions ==="
WILDCARD_ROLES=$(kubectl get clusterroles -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data.get('items', []):
    name = role['metadata']['name']
    for rule in role.get('rules', []):
        verbs = rule.get('verbs', [])
        resources = rule.get('resources', [])
        api_groups = rule.get('apiGroups', [])
        if '*' in verbs and '*' in resources:
            print(f'  [WARN] ClusterRole \"{name}\": verbs=[*] resources=[*]')
        elif '*' in verbs:
            res_str = ','.join(resources)
            print(f'  [INFO] ClusterRole \"{name}\": verbs=[*] resources=[{res_str}]')
")
if [ -n "$WILDCARD_ROLES" ]; then
  echo "$WILDCARD_ROLES"
  ISSUES=$((ISSUES + 1))
else
  echo "  [PASS] No wildcard permissions found"
fi
echo ""

# Check 3: Find Roles that can access secrets
echo "=== Check 3: Roles that can access secrets ==="
for ns in $(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}'); do
  SECRET_ROLES=$(kubectl get roles -n "$ns" -o json 2>/dev/null | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data.get('items', []):
    name = role['metadata']['name']
    ns = role['metadata']['namespace']
    for rule in role.get('rules', []):
        resources = rule.get('resources', [])
        verbs = rule.get('verbs', [])
        if 'secrets' in resources:
            verb_str = ','.join(verbs)
            print(f'  [{ns}] Role \"{name}\" can {verb_str} secrets')
" 2>/dev/null)
  if [ -n "$SECRET_ROLES" ]; then
    echo "$SECRET_ROLES"
  fi
done
echo ""

# Check 4: Find Roles that can create/modify RBAC resources
echo "=== Check 4: Roles that can modify RBAC ==="
RBAC_MODIFIERS=$(kubectl get clusterroles -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data.get('items', []):
    name = role['metadata']['name']
    if name in ['cluster-admin', 'admin', 'system:controller:clusterrole-aggregation-controller']:
        continue
    for rule in role.get('rules', []):
        api_groups = rule.get('apiGroups', [])
        resources = rule.get('resources', [])
        verbs = rule.get('verbs', [])
        if 'rbac.authorization.k8s.io' in api_groups:
            write_verbs = [v for v in verbs if v in ['create', 'update', 'patch', 'delete', '*']]
            if write_verbs:
                res_str = ','.join(resources)
                verb_str = ','.join(write_verbs)
                print(f'  [WARN] ClusterRole \"{name}\" can {verb_str} RBAC resources: {res_str}')
")
if [ -n "$RBAC_MODIFIERS" ]; then
  echo "$RBAC_MODIFIERS"
  ISSUES=$((ISSUES + 1))
else
  echo "  [PASS] No unexpected RBAC modifiers found"
fi
echo ""

# Check 5: Find ServiceAccounts bound to cluster-admin
echo "=== Check 5: ServiceAccounts with cluster-admin access ==="
SA_ADMINS=$(kubectl get clusterrolebindings -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for binding in data.get('items', []):
    ref = binding.get('roleRef', {})
    if ref.get('name') == 'cluster-admin':
        for s in binding.get('subjects', []):
            if s.get('kind') == 'ServiceAccount':
                print(f'  [CRITICAL] SA {s.get(\"namespace\", \"*\")}/{s.get(\"name\")} has cluster-admin!')
")
if [ -n "$SA_ADMINS" ]; then
  echo "$SA_ADMINS"
  ISSUES=$((ISSUES + 1))
else
  echo "  [PASS] No ServiceAccounts with cluster-admin"
fi
echo ""

# Check 6: Default service accounts with extra permissions
echo "=== Check 6: Default ServiceAccount bindings ==="
DEFAULT_BINDINGS=$(kubectl get rolebindings,clusterrolebindings --all-namespaces -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for binding in data.get('items', []):
    for s in binding.get('subjects', []):
        if s.get('kind') == 'ServiceAccount' and s.get('name') == 'default':
            bname = binding['metadata']['name']
            bns = binding['metadata'].get('namespace', 'cluster-wide')
            role = binding['roleRef']['name']
            print(f'  [WARN] Default SA in {s.get(\"namespace\", \"*\")} bound to {role} via {bname} ({bns})')
")
if [ -n "$DEFAULT_BINDINGS" ]; then
  echo "$DEFAULT_BINDINGS"
  ISSUES=$((ISSUES + 1))
else
  echo "  [PASS] No custom bindings for default ServiceAccounts"
fi

echo ""
echo "============================================"
echo "  Audit Complete: $ISSUES potential issues found"
echo "============================================"
SCRIPT

chmod +x /tmp/rbac-audit.sh
bash /tmp/rbac-audit.sh
```

**Expected Output (varies based on cluster state):**

```
============================================
  RBAC Security Audit
============================================

=== Check 1: ClusterRoleBindings granting cluster-admin ===
  Binding: cluster-admin -> User/kubernetes-admin (ns: )
  Binding: kubeadm:cluster-admins -> Group/kubeadm:cluster-admins (ns: )

=== Check 2: Roles with wildcard (*) permissions ===
  [WARN] ClusterRole "cluster-admin": verbs=[*] resources=[*]
  [INFO] ClusterRole "admin": verbs=[*] resources=[...some resources...]

=== Check 3: Roles that can access secrets ===
  [development] Role "developer-role" can get,list secrets

=== Check 4: Roles that can modify RBAC ===
  [PASS] No unexpected RBAC modifiers found

=== Check 5: ServiceAccounts with cluster-admin access ===
  [PASS] No ServiceAccounts with cluster-admin

=== Check 6: Default ServiceAccount bindings ===
  [PASS] No custom bindings for default ServiceAccounts

============================================
  Audit Complete: 3 potential issues found
============================================
```

**Your task:** Extend the script to also check:

1. Roles that can exec into pods (potential data exfiltration vector)
2. Roles that can create pods (can be used to escalate privileges)

---

## Cleanup

```bash
# Delete namespaces (removes all resources within them)
kubectl delete namespace development staging production --ignore-not-found

# Delete cluster-level resources
kubectl delete clusterrole cluster-viewer --ignore-not-found
kubectl delete clusterrolebinding monitoring-viewer-binding --ignore-not-found
kubectl delete serviceaccount monitoring-sa --ignore-not-found

# Delete the kind cluster
kind delete cluster --name rbac-lab

# Remove temporary files
rm -f /tmp/rbac-audit.sh
```

---

## Summary

In this lab, you implemented comprehensive RBAC controls:

| Topic                   | What You Did                                                         |
|-------------------------|----------------------------------------------------------------------|
| ServiceAccounts         | Created dedicated SAs for developers, QA, deployers, and monitoring  |
| Roles                   | Created namespace-scoped Roles with specific permissions             |
| RoleBindings            | Bound Roles to ServiceAccounts within specific namespaces            |
| ClusterRoles            | Created cluster-wide read-only access with a ClusterRole             |
| ClusterRoleBindings     | Granted cluster-wide and namespace-scoped access using ClusterRoles  |
| CI/CD Least Privilege   | Designed a tightly scoped Role for a CI/CD deployment pipeline       |
| RBAC Audit              | Built a script to detect overly permissive configurations            |

Key takeaways:

- **Least privilege** means granting only the minimum permissions required for a specific task
- **Namespace-scoped Roles** are preferred over ClusterRoles when the access does not need to span namespaces
- **ClusterRoles bound with RoleBindings** provide reusable permission sets scoped to specific namespaces
- **Avoid granting `delete` to CI/CD** pipelines to limit the blast radius of compromised credentials
- The **default ServiceAccount** should never have extra permissions; always create dedicated SAs
- **Regular RBAC audits** are essential to detect permission drift and overly permissive configurations

---

## Solutions

<details>
<summary>Question: Why exclude delete from CI/CD?</summary>

Excluding `delete` permissions from the CI/CD service account is a critical security practice:

**Blast radius limitation:**

- If the CI/CD pipeline credentials are compromised (stolen token, supply chain attack), the attacker can only create or update resources, not destroy them
- This prevents a scenario where an attacker deletes all production deployments

**Operational safety:**

- CI/CD pipelines should deploy new versions, not remove existing ones
- Resource cleanup should be a separate, manually authorized operation
- This prevents accidental deletions from buggy pipeline scripts

**Separation of duties:**

- Deployment is automated (CI/CD pipeline)
- Destruction requires human authorization (administrator)
- This follows the principle of least privilege and separation of concerns

If deletion IS required in specific cases, create a separate Role with delete permissions and bind it to a different ServiceAccount that requires additional approval to use.

</details>

<details>
<summary>Challenge: Extended RBAC Audit Checks</summary>

Add these checks to the `rbac-audit.sh` script:

```bash
# Check 7: Roles that allow pod exec
echo "=== Check 7: Roles that allow pod/exec ==="
for ns in $(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}'); do
  kubectl get roles -n "$ns" -o json 2>/dev/null | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data.get('items', []):
    name = role['metadata']['name']
    ns = role['metadata']['namespace']
    for rule in role.get('rules', []):
        resources = rule.get('resources', [])
        if 'pods/exec' in resources or ('pods' in resources and '*' in resources):
            verbs = ','.join(rule.get('verbs', []))
            print(f'  [{ns}] Role \"{name}\" allows pods/exec with verbs: {verbs}')
" 2>/dev/null
done
echo ""

# Check 8: Roles that can create pods (privilege escalation risk)
echo "=== Check 8: Roles that can create pods (privilege escalation risk) ==="
for ns in $(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}'); do
  kubectl get roles -n "$ns" -o json 2>/dev/null | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data.get('items', []):
    name = role['metadata']['name']
    ns = role['metadata']['namespace']
    for rule in role.get('rules', []):
        resources = rule.get('resources', [])
        verbs = rule.get('verbs', [])
        if 'pods' in resources and ('create' in verbs or '*' in verbs):
            print(f'  [{ns}] Role \"{name}\" can create pods')
            print(f'    Risk: User could create a pod that mounts secrets or runs as privileged')
" 2>/dev/null
done
```

**Why pod creation is a privilege escalation risk:**
A user who can create pods but not directly read secrets can:

1. Create a pod that mounts a secret as a volume
2. Exec into the pod and read the secret
3. Create a privileged pod to escape to the node
4. Create a pod with a specific ServiceAccount to inherit its permissions

This is why Pod Security Standards and admission controllers are essential even when RBAC is properly configured.

</details>
