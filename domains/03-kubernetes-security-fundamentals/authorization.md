# Authorization

## Overview

Kubernetes authorization determines whether an authenticated request is permitted to perform a specific action on a specific resource. The API server evaluates authorization after authentication succeeds, using one or more configurable authorization modes. **RBAC (Role-Based Access Control)** is the dominant authorization mode and the primary focus for the KCSA exam, but you must also understand Node, ABAC, and Webhook authorization.

## Key Topics

### Authorization Modes

Kubernetes supports four authorization modes, configured via the `--authorization-mode` flag on the API server. Multiple modes can be enabled simultaneously and are evaluated in order.

| Mode | Description | Common Usage |
|------|-------------|-------------|
| **RBAC** | Role-based access control using Roles and Bindings | Default and recommended for all clusters |
| **Node** | Special-purpose authorizer for kubelet requests | Always enabled alongside RBAC |
| **ABAC** | Attribute-based access control using static policy files | Legacy; rarely used |
| **Webhook** | Delegates authorization to an external HTTP service | Integration with external policy engines (OPA) |

```bash
# Typical API server configuration
kube-apiserver \
  --authorization-mode=Node,RBAC \
  # ... other flags
```

**Authorization evaluation order:**

1. Modes are evaluated in the order specified in `--authorization-mode`
2. If a mode **allows** the request, the request proceeds (short-circuit allow)
3. If a mode **denies** the request, the next mode is tried
4. If **no mode allows** the request, it is **denied** (default deny)

### RBAC In Depth

RBAC uses four resource types to define permissions:

```
┌──────────────────────────────────────────────────────┐
│                   Namespace-Scoped                    │
│                                                      │
│  ┌──────────┐          ┌──────────────┐              │
│  │   Role   │◄─────────│ RoleBinding  │──────►User/  │
│  │ (verbs + │          │              │       Group/ │
│  │resources)│          └──────────────┘       SA     │
│  └──────────┘                                        │
└──────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────┐
│                   Cluster-Scoped                      │
│                                                      │
│  ┌──────────────┐      ┌────────────────────┐        │
│  │ ClusterRole  │◄─────│ClusterRoleBinding   │──►User│
│  │ (verbs +     │      │                    │   Group│
│  │  resources)  │      └────────────────────┘   SA   │
│  └──────────────┘                                    │
│         ▲                                            │
│         │              ┌──────────────┐              │
│         └──────────────│ RoleBinding  │──────►User/  │
│    (ClusterRole used   │ (namespace)  │       Group  │
│     in a namespace)    └──────────────┘              │
└──────────────────────────────────────────────────────┘
```

#### Role

A **Role** defines permissions within a specific namespace.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: development
rules:
  - apiGroups: [""]          # "" = core API group
    resources: ["pods"]
    verbs: ["get", "watch", "list"]
  - apiGroups: [""]
    resources: ["pods/log"]   # Sub-resource
    verbs: ["get"]
```

#### ClusterRole

A **ClusterRole** defines permissions cluster-wide or for cluster-scoped resources.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "watch", "list"]
  # Cluster-scoped resources (no namespace)
  - apiGroups: [""]
    resources: ["nodes"]
    verbs: ["get", "list"]
  # Non-resource URLs
  - nonResourceURLs: ["/healthz", "/healthz/*"]
    verbs: ["get"]
```

**ClusterRoles can be referenced by both ClusterRoleBindings and RoleBindings:**

- A **ClusterRoleBinding** grants the ClusterRole's permissions **cluster-wide**
- A **RoleBinding** referencing a ClusterRole grants permissions **only within the RoleBinding's namespace**

#### RoleBinding

A **RoleBinding** binds a Role (or ClusterRole) to subjects within a namespace.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-pods
  namespace: development
subjects:
  # Human user
  - kind: User
    name: alice
    apiGroup: rbac.authorization.k8s.io
  # Group
  - kind: Group
    name: developers
    apiGroup: rbac.authorization.k8s.io
  # ServiceAccount
  - kind: ServiceAccount
    name: cicd-pipeline
    namespace: cicd        # ServiceAccount namespace (can differ from RoleBinding namespace)
roleRef:
  kind: Role               # or ClusterRole
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
```

#### ClusterRoleBinding

A **ClusterRoleBinding** binds a ClusterRole to subjects cluster-wide.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cluster-admin-binding
subjects:
  - kind: User
    name: admin@example.com
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
```

### RBAC Verbs

Verbs map to HTTP methods on the API server:

| Verb | HTTP Method | Description |
|------|-------------|-------------|
| `get` | GET (individual) | Read a single resource |
| `list` | GET (collection) | List resources |
| `watch` | GET (with watch) | Watch for changes |
| `create` | POST | Create a resource |
| `update` | PUT | Replace a resource entirely |
| `patch` | PATCH | Partially modify a resource |
| `delete` | DELETE (individual) | Delete a single resource |
| `deletecollection` | DELETE (collection) | Delete multiple resources at once |

**Special verbs:**

- `bind` -- allows creating RoleBindings/ClusterRoleBindings that reference a Role/ClusterRole
- `escalate` -- allows modifying a Role/ClusterRole to grant permissions the user does not have
- `impersonate` -- allows impersonating another user, group, or ServiceAccount

### Resource vs. Non-Resource URLs

**Resource URLs** follow the pattern: `/api/v1/namespaces/{namespace}/{resource}/{name}`

```yaml
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
```

**Non-resource URLs** are API endpoints that are not tied to Kubernetes resources:

```yaml
rules:
  - nonResourceURLs: ["/healthz", "/livez", "/readyz", "/metrics"]
    verbs: ["get"]
```

**Resource names** can be used to restrict access to specific named resources:

```yaml
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["my-config"]  # Only this specific ConfigMap
    verbs: ["get", "update"]
```

### Built-In ClusterRoles

Kubernetes ships with several default ClusterRoles:

| ClusterRole | Description | Scope |
|------------|-------------|-------|
| **cluster-admin** | Full access to all resources in the cluster (superuser) | Cluster-wide |
| **admin** | Full access within a namespace (no resource quotas or namespace itself) | Namespace (via RoleBinding) |
| **edit** | Read/write to most resources in a namespace (no Roles, RoleBindings) | Namespace (via RoleBinding) |
| **view** | Read-only access to most resources (no secrets, roles, bindings) | Namespace (via RoleBinding) |

```bash
# List all built-in ClusterRoles
kubectl get clusterroles | grep -v "system:"

# View the permissions of a built-in role
kubectl describe clusterrole admin

# Grant the "edit" role to user "bob" in the "staging" namespace
kubectl create rolebinding bob-edit \
  --clusterrole=edit \
  --user=bob \
  --namespace=staging
```

**Important distinctions between built-in roles:**

- **admin** can manage Roles and RoleBindings within the namespace (can delegate access)
- **edit** cannot manage Roles/RoleBindings (cannot delegate access)
- **view** cannot read Secrets (to prevent exposure of credentials)
- **cluster-admin** should only be bound via ClusterRoleBinding, and only to break-glass accounts

### Aggregated ClusterRoles

Aggregated ClusterRoles allow you to combine multiple ClusterRoles into a single one using label selectors. The built-in `admin`, `edit`, and `view` roles are aggregated.

```yaml
# A ClusterRole that aggregates rules from ClusterRoles with matching labels
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: monitoring-view
  labels:
    # This label causes rules to be aggregated into the "view" ClusterRole
    rbac.authorization.k8s.io/aggregate-to-view: "true"
rules:
  - apiGroups: ["monitoring.coreos.com"]
    resources: ["prometheusrules", "servicemonitors"]
    verbs: ["get", "list", "watch"]
```

When you label a ClusterRole with `rbac.authorization.k8s.io/aggregate-to-view: "true"`, its rules are automatically merged into the built-in `view` ClusterRole. The same mechanism works for `admin` and `edit`.

### Least Privilege Principle

RBAC should follow the **principle of least privilege** -- grant only the minimum permissions required:

```yaml
# BAD: Overly broad permissions
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: too-permissive
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]

---
# GOOD: Specific, minimal permissions
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-deployer
  namespace: production
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "update", "patch"]
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
```

Best practices:

- **Use Roles over ClusterRoles** when permissions are only needed in a specific namespace
- **Use RoleBindings over ClusterRoleBindings** to scope access
- **Never use wildcards** (`*`) for apiGroups, resources, or verbs in production
- **Avoid binding `cluster-admin`** except for break-glass scenarios
- **Regularly audit RBAC** -- review who has access to what

### Node Authorization

The **Node authorizer** is a special-purpose mode that grants kubelets permissions based on the pods scheduled to their node.

- A kubelet can only read Secrets, ConfigMaps, PVs, and PVCs that are mounted by pods on its node
- A kubelet can only modify its own Node object and Pod status for pods on its node
- Kubelets must identify as `system:node:<nodeName>` and be in the `system:nodes` group

### ABAC Authorization (Legacy)

Attribute-Based Access Control uses a static JSON policy file:

```json
{"apiVersion": "abac.authorization.kubernetes.io/v1beta1", "kind": "Policy", "spec": {"user": "alice", "namespace": "production", "resource": "pods", "readonly": true}}
```

- Configured via `--authorization-policy-file`
- Requires API server restart to change policies
- **Not recommended** -- RBAC is preferred for all new deployments

### Webhook Authorization

Delegates authorization decisions to an external service:

```bash
kube-apiserver \
  --authorization-mode=Node,RBAC,Webhook \
  --authorization-webhook-config-file=/etc/kubernetes/webhook-authz-config.yaml
```

Used to integrate with external policy engines like **Open Policy Agent (OPA)** or **Styra DAS**.

### Checking Permissions

```bash
# Check if the current user can perform an action
kubectl auth can-i create deployments --namespace=production
# yes / no

# Check if another user can perform an action (requires RBAC read permissions)
kubectl auth can-i get secrets --namespace=production --as=alice
# no

# List all actions the current user can perform in a namespace
kubectl auth can-i --list --namespace=production

# Check ServiceAccount permissions
kubectl auth can-i get pods \
  --as=system:serviceaccount:cicd:cicd-pipeline \
  --namespace=production
```

## Practice Example

**Scenario:** You need to create an RBAC configuration where:

- Developers can view and manage pods, deployments, and services in the `staging` namespace
- The CI/CD pipeline ServiceAccount can deploy applications to the `production` namespace
- A security team can read audit-related resources cluster-wide

```yaml
# Developer Role for staging namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: developer
  namespace: staging
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log", "pods/exec", "services", "configmaps"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: ["apps"]
    resources: ["deployments", "replicasets"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
# Bind the developer role to the "developers" group
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developer-binding
  namespace: staging
subjects:
  - kind: Group
    name: developers
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: developer
  apiGroup: rbac.authorization.k8s.io
---
# CI/CD pipeline ServiceAccount
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cicd-deployer
  namespace: cicd
---
# CI/CD deployer Role for production
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: deployer
  namespace: production
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
  - apiGroups: [""]
    resources: ["services", "configmaps"]
    verbs: ["get", "list", "create", "update", "patch"]
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
# Bind deployer role to the CI/CD ServiceAccount in production
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cicd-deployer-binding
  namespace: production
subjects:
  - kind: ServiceAccount
    name: cicd-deployer
    namespace: cicd
roleRef:
  kind: Role
  name: deployer
  apiGroup: rbac.authorization.k8s.io
---
# Security team ClusterRole for cluster-wide read access to events and audit
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: security-auditor
rules:
  - apiGroups: [""]
    resources: ["events", "namespaces", "pods"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list", "watch"]
  - nonResourceURLs: ["/healthz", "/readyz"]
    verbs: ["get"]
---
# Bind the security auditor ClusterRole
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: security-team-binding
subjects:
  - kind: Group
    name: security-team
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: security-auditor
  apiGroup: rbac.authorization.k8s.io
```

```bash
# Verify permissions
kubectl auth can-i create deployments -n staging --as=alice
# Assuming alice is in "developers" group: yes

kubectl auth can-i delete deployments -n production \
  --as=system:serviceaccount:cicd:cicd-deployer
# no (only get, list, watch, create, update, patch -- not delete)

kubectl auth can-i get events --all-namespaces --as=bob
# Assuming bob is in "security-team" group: yes
```

## Key Points to Remember

1. **RBAC is the default and recommended authorization mode** -- it is enabled on virtually all production Kubernetes clusters and is the primary focus for the exam.

2. **Four RBAC resources** -- Role (namespace-scoped permissions), ClusterRole (cluster-wide permissions), RoleBinding (namespace-scoped binding), ClusterRoleBinding (cluster-wide binding).

3. **A RoleBinding can reference a ClusterRole** -- this grants the ClusterRole's permissions only within the RoleBinding's namespace. This is a common pattern for reusing ClusterRoles across namespaces.

4. **RBAC is additive (allow-only)** -- there are no deny rules. If no rule grants a permission, it is denied. You cannot explicitly deny an action via RBAC.

5. **The built-in `view` role cannot read Secrets** -- this is intentional. Use the `edit` or `admin` roles for Secret access, or create a custom role.

6. **Use `kubectl auth can-i`** to verify permissions for any user, group, or ServiceAccount. This is the primary debugging tool for authorization issues.

7. **Node authorization limits kubelet access** to only the resources (Secrets, ConfigMaps, PVs/PVCs) that are referenced by pods scheduled on that specific node.

## Study Resources

- [RBAC Authorization - Official Documentation](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [Using RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [Authorization Overview](https://kubernetes.io/docs/reference/access-authn-authz/authorization/)
- [Node Authorization](https://kubernetes.io/docs/reference/access-authn-authz/node/)
- [Webhook Authorization](https://kubernetes.io/docs/reference/access-authn-authz/webhook/)
- [Checking API Access](https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access)

## Hands-On Practice

Practice exercises for Authorization are available in the [labs directory](../../labs/03-kubernetes-security-fundamentals/).
