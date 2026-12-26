# poc-k8s-user-audit

## Objectives

Local proof of concept for Kubernetes audit logging and user tracing with certificate-based authentication. For learning and local testing only, not production.

- create a Kind cluster using its default CA (no custom CA)
- generate Kind-CA-signed certificates for `mark` (developers) and `wayne` (devops)
- enable kube-apiserver audit logging with an audit policy file
- trace `mark` and `wayne` activity in the audit log
- enforce namespace-scoped RBAC and verify allowed / denied access

## References

- [Kubernetes audit logging](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes RBAC authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [OpenSSL documentation](https://www.openssl.org/docs/)

## Environment

Tested on Windows and Linux. Each command block shows `bash` (Linux/macOS) first, then `ps1` (PowerShell/Windows).

- kind: v0.33.0 (defaults to node image kindest/node:v1.37.0)
- Docker: 29.10.1
- kubectl: v1.36.1
- OpenSSL: 3.6.0

## Procedures

Run all commands from the repo root.

### 1. Create the Kind cluster with audit logging

Kind generates its own CA at `/etc/kubernetes/pki/ca.crt` / `ca.key` on the control plane. We use this default CA to sign user certificates.

Create an audit policy file:

Create `audit/policy.yaml`:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: RequestResponse
  users: ["mark", "wayne"]
  resources:
  - group: ""
    resources: ["pods", "services", "deployments", "namespaces", "nodes"]
- level: Metadata
```

> **Note:** In an audit policy, `users` and `verbs` are matched exactly — `"*"` is not a wildcard (only `resources` and `nonResourceURLs` support `*`). Omit the field (or use an empty list) to match all, as in the catch-all `Metadata` rule above.

Create `kind-config-v1beta4-list.yaml` (mounts the audit policy and enables kube-apiserver audit flags):

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: rbac-audit
nodes:
- role: control-plane
  extraMounts:
  - hostPath: ./audit/policy.yaml
    containerPath: /etc/kubernetes/pki/audit-policy.yaml
    readOnly: true
  kubeadmConfigPatches:
  - |
    apiVersion: kubeadm.k8s.io/v1beta4
    kind: ClusterConfiguration
    metadata:
      name: config
    apiServer:
      extraArgs:
      - name: audit-policy-file
        value: /etc/kubernetes/pki/audit-policy.yaml
      - name: audit-log-path
        value: /var/log/kube-audit/audit.log
      - name: audit-log-maxage
        value: "30"
      - name: "audit-log-maxbackup"
        value: "3"
      - name: "audit-log-maxsize"
        value: "100"
      extraVolumes:
      - name: audit-policy
        hostPath: /etc/kubernetes/pki/audit-policy.yaml
        mountPath: /etc/kubernetes/pki/audit-policy.yaml
        readOnly: true
        pathType: File
      - name: audit-log
        hostPath: /var/log/kube-audit
        mountPath: /var/log/kube-audit
        readOnly: false
        pathType: DirectoryOrCreate
```

**Linux:**

```bash
kind create cluster --config kind-config-v1beta4-list.yaml --name rbac-audit
```

**Windows:**

```ps1
kind create cluster --config kind-config-v1beta4-list.yaml --name rbac-audit
```

Verify:

**Linux:**

```bash
kubectl cluster-info --context kind-rbac-audit
```

**Windows:**

```ps1
kubectl cluster-info --context kind-rbac-audit
```

> **Important about audit logging:** The `kubeadmConfigPatches` in `kind-config-v1beta4-list.yaml` is the documented way to enable kube-apiserver audit logging in kind. However, in some environments (including kind v0.33.0 on Windows/Docker Desktop), these patches may be silently ignored and the audit flags will not appear in the kube-apiserver static pod manifest. If that happens, audit logging will not work until you manually patch the manifest or use a kind version that properly applies `kubeadmConfigPatches`.

Check if audit flags were applied:

```bash
docker exec rbac-audit-control-plane grep -i audit /etc/kubernetes/manifests/kube-apiserver.yaml
```

If no audit flags appear, see the **Manual audit logging setup** subsection below. If the kube-apiserver crashes after patching, your environment may not support audit logging via static pod manifest edits — try a different kind version or run kind on Linux instead of Windows/Docker Desktop.

#### Manual audit logging setup

If `kubeadmConfigPatches` did not apply the audit flags, patch the kube-apiserver static pod manifest directly inside the control plane container:

**Linux:**

```bash
# Copy the audit policy into the control plane
docker cp audit/policy.yaml rbac-audit-control-plane:/etc/kubernetes/pki/audit-policy.yaml
docker exec rbac-audit-control-plane mkdir -p /var/log/kube-audit

# Add audit flags using Perl (preserves YAML indentation better than sed)
docker exec rbac-audit-control-plane sh -c '
perl -i -pe "if (/--runtime-config=/) { \$_ .= \"    - --audit-policy-file=/etc/kubernetes/pki/audit-policy.yaml\n    - --audit-log-path=/var/log/kube-audit/audit.log\n    - --audit-log-maxage=30\n    - --audit-log-maxbackup=3\n    - --audit-log-maxsize=100\n\" }" /etc/kubernetes/manifests/kube-apiserver.yaml
'

# Add volume mount and volume for the audit log
docker exec rbac-audit-control-plane sh -c '
perl -i -pe "if (/name: usr-share-ca-certificates/ && !\$done_mount++) { \$_ .= \"    - mountPath: /var/log/kube-audit\n      name: audit-log\n      readOnly: false\n\" }" /etc/kubernetes/manifests/kube-apiserver.yaml
perl -i -pe "if (/name: usr-share-ca-certificates/ && !\$done_vol++) { \$_ .= \"  - hostPath:\n      path: /var/log/kube-audit\n      type: DirectoryOrCreate\n    name: audit-log\n\" }" /etc/kubernetes/manifests/kube-apiserver.yaml
'
```

**Windows:**

```ps1
# Copy the audit policy into the control plane
docker cp audit/policy.yaml rbac-audit-control-plane:/etc/kubernetes/pki/audit-policy.yaml
docker exec rbac-audit-control-plane mkdir -p /var/log/kube-audit

# Add audit flags
docker exec rbac-audit-control-plane sh -c "perl -i -pe \"if (/--runtime-config=/) { \$_ .= \\\"    - --audit-policy-file=/etc/kubernetes/pki/audit-policy.yaml\\n    - --audit-log-path=/var/log/kube-audit/audit.log\\n    - --audit-log-maxage=30\\n    - --audit-log-maxbackup=3\\n    - --audit-log-maxsize=100\\n\\\" }\" /etc/kubernetes/manifests/kube-apiserver.yaml"
```

Wait ~20 seconds for the kubelet to restart the kube-apiserver, then verify:

```bash
kubectl cluster-info --context kind-rbac-audit
docker exec rbac-audit-control-plane grep -i audit /etc/kubernetes/manifests/kube-apiserver.yaml
docker exec rbac-audit-control-plane ls -la /var/log/kube-audit/
```

If the kube-apiserver crashes after patching, your kind/Windows environment does not support audit logging via static pod manifest edits. Try running kind on Linux instead.


### 2. Retrieve the Kind CA and private key

Copy Kind's built-in CA locally so we can sign user certificates.

**Linux:**

```bash
docker cp rbac-audit-control-plane:/etc/kubernetes/pki/ca.crt ./openssl/ca.crt
docker cp rbac-audit-control-plane:/etc/kubernetes/pki/ca.key ./openssl/ca.key
```

**Windows:**

```ps1
docker cp rbac-audit-control-plane:/etc/kubernetes/pki/ca.crt ./openssl/ca.crt
docker cp rbac-audit-control-plane:/etc/kubernetes/pki/ca.key ./openssl/ca.key
```

### 3. Generate Individual Developer Credentials (mark)

Generate Private Key:

**Linux:**

```bash
openssl genrsa -out openssl/developers/mark.key 2048
```

**Windows:**

```ps1
openssl genrsa -out openssl/developers/mark.key 2048
```

Generate Certificate Signing Request:

**Linux:**

```bash
openssl req -new -key openssl/developers/mark.key -out openssl/developers/mark.csr -subj "/CN=mark/O=developers"
```

**Windows:**

```ps1
openssl req -new -key openssl/developers/mark.key -out openssl/developers/mark.csr -subj "/CN=mark/O=developers"
```

Create `openssl/client.ext`:

```txt
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
```

Sign Developer Certificate with Kind's CA:

**Linux:**

```bash
openssl x509 -req \
  -in openssl/developers/mark.csr \
  -CA openssl/ca.crt \
  -CAkey openssl/ca.key \
  -CAcreateserial \
  -out openssl/developers/mark.crt \
  -days 90 \
  -sha256 \
  -extfile openssl/client.ext
```

**Windows:**

```ps1
openssl x509 -req `
  -in openssl/developers/mark.csr `
  -CA openssl/ca.crt `
  -CAkey openssl/ca.key `
  -CAcreateserial `
  -out openssl/developers/mark.crt `
  -days 90 `
  -sha256 `
  -extfile openssl/client.ext
```

Verify:

**Linux:**

```bash
openssl x509 -in openssl/developers/mark.crt -noout -subject -issuer -dates -text
openssl verify -CAfile openssl/ca.crt openssl/developers/mark.crt
```

**Windows:**

```ps1
openssl x509 -in openssl/developers/mark.crt -noout -subject -issuer -dates -text
openssl verify -CAfile openssl/ca.crt openssl/developers/mark.crt
```

Recommended production workflow: Have each employee generate their private key locally and submit only their CSR to the administrator.

### 4. Generate DevOps Credentials for wayne

Generate Private Key:

**Linux:**

```bash
openssl genrsa -out openssl/devops/wayne.key 2048
```

**Windows:**

```ps1
openssl genrsa -out openssl/devops/wayne.key 2048
```

Generate Certificate Signing Request:

**Linux:**

```bash
openssl req -new -key openssl/devops/wayne.key -out openssl/devops/wayne.csr -subj "/CN=wayne/O=devops"
```

**Windows:**

```ps1
openssl req -new -key openssl/devops/wayne.key -out openssl/devops/wayne.csr -subj "/CN=wayne/O=devops"
```

Create `openssl/client.ext`:

```txt
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
```

Sign DevOps Certificate with Kind's CA:

**Linux:**

```bash
openssl x509 -req \
  -in openssl/devops/wayne.csr \
  -CA openssl/ca.crt \
  -CAkey openssl/ca.key \
  -CAcreateserial \
  -out openssl/devops/wayne.crt \
  -days 90 \
  -sha256 \
  -extfile openssl/client.ext
```

**Windows:**

```ps1
openssl x509 -req `
  -in openssl/devops/wayne.csr `
  -CA openssl/ca.crt `
  -CAkey openssl/ca.key `
  -CAcreateserial `
  -out openssl/devops/wayne.crt `
  -days 90 `
  -sha256 `
  -extfile openssl/client.ext
```

Verify:

**Linux:**

```bash
openssl x509 -in openssl/devops/wayne.crt -noout -subject -issuer -dates -text
openssl verify -CAfile openssl/ca.crt openssl/devops/wayne.crt
```

**Windows:**

```ps1
openssl x509 -in openssl/devops/wayne.crt -noout -subject -issuer -dates -text
openssl verify -CAfile openssl/ca.crt openssl/devops/wayne.crt
```

### 5. Establish Kubernetes RBAC

Create namespaces:

**Linux:**

```bash
kubectl create namespace development
kubectl create namespace staging
kubectl create namespace production
```

**Windows:**

```ps1
kubectl create namespace development
kubectl create namespace staging
kubectl create namespace production
```

Create a Developer Role

Create `manifests/developers/developer-role.yaml`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: developer-reader
  namespace: development
rules:
  - apiGroups: [""]
    resources:
      - pods
      - services
    verbs:
      - get
      - list
      - watch

  - apiGroups: ["apps"]
    resources:
      - deployments
    verbs:
      - get
      - list
      - watch
```

apply:

**Linux:**

```bash
kubectl apply -f manifests/developers/developer-role.yaml
```

**Windows:**

```ps1
kubectl apply -f manifests/developers/developer-role.yaml
```

Bind the Role to the Developers group

Create `manifests/developers/developer-binding.yaml`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developers-reader-binding
  namespace: development
subjects:
  - kind: Group
    name: developers
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: developer-reader
```

apply:

**Linux:**

```bash
kubectl apply -f manifests/developers/developer-binding.yaml
```

**Windows:**

```ps1
kubectl apply -f manifests/developers/developer-binding.yaml
```

Create a DevOps ClusterRole for wayne

Create `manifests/devops/devops-role.yaml`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: devops-reader
rules:
  - apiGroups: [""]
    resources:
      - pods
      - services
    verbs:
      - get
      - list
      - watch
      - update
      - patch
      - delete

  - apiGroups: ["apps"]
    resources:
      - deployments
    verbs:
      - get
      - list
      - watch
      - update
      - patch
      - delete
```

apply:

**Linux:**

```bash
kubectl apply -f manifests/devops/devops-role.yaml
```

**Windows:**

```ps1
kubectl apply -f manifests/devops/devops-role.yaml
```

Bind the DevOps ClusterRole to wayne

Create `manifests/devops/devops-binding.yaml`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: wayne-devops-binding
subjects:
  - kind: User
    name: wayne
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: devops-reader
```

apply:

**Linux:**

```bash
kubectl apply -f manifests/devops/devops-binding.yaml
```

**Windows:**

```ps1
kubectl apply -f manifests/devops/devops-binding.yaml
```

### 6. Create Individual Kubeconfig Files

Retrieve the Kubernetes API server address:

**Linux:**

```bash
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
```

**Windows:**

```ps1
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
```

Create Mark kubeconfig:

**Linux:**

```bash
server=$(kubectl config view --context kind-rbac-audit --minify -o jsonpath='{.clusters[0].cluster.server}')

kubectl config set-cluster kind-rbac-audit \
  --server="$server" \
  --certificate-authority=openssl/ca.crt \
  --embed-certs=true \
  --kubeconfig=kubeconfigs/developers/mark.kubeconfig
```

**Windows:**

```ps1
$server = kubectl config view --context kind-rbac-audit --minify -o jsonpath='{.clusters[0].cluster.server}'

kubectl config set-cluster kind-rbac-audit `
  --server="$server" `
  --certificate-authority=openssl/ca.crt `
  --embed-certs=true `
  --kubeconfig="kubeconfigs/developers/mark.kubeconfig"
```

Add Mark's credentials:

**Linux:**

```bash
kubectl config set-credentials mark \
  --client-certificate=openssl/developers/mark.crt \
  --client-key=openssl/developers/mark.key \
  --embed-certs=true \
  --kubeconfig=kubeconfigs/developers/mark.kubeconfig
```

**Windows:**

```ps1
kubectl config set-credentials mark `
  --client-certificate=openssl/developers/mark.crt `
  --client-key=openssl/developers/mark.key `
  --embed-certs=true `
  --kubeconfig=kubeconfigs/developers/mark.kubeconfig
```

Create Mark's context:

**Linux:**

```bash
kubectl config set-context mark-context \
  --cluster=kind-rbac-audit \
  --user=mark \
  --namespace=development \
  --kubeconfig=kubeconfigs/developers/mark.kubeconfig
```

**Windows:**

```ps1
kubectl config set-context mark-context `
  --cluster=kind-rbac-audit `
  --user=mark `
  --namespace=development `
  --kubeconfig=kubeconfigs/developers/mark.kubeconfig
```

Activate Mark's context:

**Linux:**

```bash
kubectl config use-context mark-context --kubeconfig=kubeconfigs/developers/mark.kubeconfig
```

**Windows:**

```ps1
kubectl config use-context mark-context --kubeconfig="kubeconfigs/developers/mark.kubeconfig"
```

Use Mark's kubeconfig:

**Linux:**

```bash
export KUBECONFIG="./kubeconfigs/developers/mark.kubeconfig"
```

**Windows:**

```ps1
$env:KUBECONFIG = ".\kubeconfigs\developers\mark.kubeconfig"
```

Create wayne kubeconfig:

**Linux:**

```bash
server=$(kubectl config view --context kind-rbac-audit --minify -o jsonpath='{.clusters[0].cluster.server}')

kubectl config set-cluster kind-rbac-audit \
  --server="$server" \
  --certificate-authority=openssl/ca.crt \
  --embed-certs=true \
  --kubeconfig=kubeconfigs/devops/wayne.kubeconfig
```

**Windows:**

```ps1
$server = kubectl config view --context kind-rbac-audit --minify -o jsonpath='{.clusters[0].cluster.server}'

kubectl config set-cluster kind-rbac-audit `
  --server="$server" `
  --certificate-authority=openssl/ca.crt `
  --embed-certs=true `
  --kubeconfig="kubeconfigs\devops\wayne.kubeconfig"
```

Add wayne's credentials:

**Linux:**

```bash
kubectl config set-credentials wayne \
  --client-certificate=openssl/devops/wayne.crt \
  --client-key=openssl/devops/wayne.key \
  --embed-certs=true \
  --kubeconfig=kubeconfigs/devops/wayne.kubeconfig
```

**Windows:**

```ps1
kubectl config set-credentials wayne `
  --client-certificate=openssl/devops/wayne.crt `
  --client-key=openssl/devops/wayne.key `
  --embed-certs=true `
  --kubeconfig=kubeconfigs/devops/wayne.kubeconfig
```

Create wayne's context:

**Linux:**

```bash
kubectl config set-context wayne-context \
  --cluster=kind-rbac-audit \
  --user=wayne \
  --namespace=development \
  --kubeconfig=kubeconfigs/devops/wayne.kubeconfig
```

**Windows:**

```ps1
kubectl config set-context wayne-context `
  --cluster=kind-rbac-audit `
  --user=wayne `
  --namespace=development `
  --kubeconfig=kubeconfigs/devops/wayne.kubeconfig
```

Activate wayne's context:

**Linux:**

```bash
kubectl config use-context wayne-context --kubeconfig=kubeconfigs/devops/wayne.kubeconfig
```

**Windows:**

```ps1
kubectl config use-context wayne-context --kubeconfig="kubeconfigs/devops/wayne.kubeconfig"
```

Use wayne's kubeconfig:

**Linux:**

```bash
export KUBECONFIG="./kubeconfigs/devops/wayne.kubeconfig"
```

**Windows:**

```ps1
$env:KUBECONFIG = ".\kubeconfigs\devops\wayne.kubeconfig"
```

### 7. Verify Authentication and Authorization

Verify (mark):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth whoami
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth whoami
```

Test allowed operations (mark):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth can-i get pods -n development
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth can-i get pods -n development
```

Test restricted operations (mark):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth can-i delete pods -n development
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth can-i delete pods -n development
```

Try accessing production (mark):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth can-i get pods -n production
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig auth can-i get pods -n production
```

Verify (wayne):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth whoami
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth whoami
```

Test allowed operations (wayne):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get pods -n development
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get pods -n staging
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get pods -n production
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get pods -n development
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get pods -n staging
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get pods -n production
```

Test restricted operations (wayne):

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i create clusterrole
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get nodes
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i delete namespace
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i create clusterrole
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i get nodes
kubectl --kubeconfig=kubeconfigs/devops/wayne.kubeconfig auth can-i delete namespace
```

### 8. Trace User Activity in the Audit Log

> **Prerequisite:** Audit logging must be enabled on the kube-apiserver (see Section 1, "Manual audit logging setup" if `kubeadmConfigPatches` did not apply the flags automatically). Without this, no audit log will be written.

The kube-apiserver writes audit events to `/var/log/kube-audit/audit.log` inside the control plane container, filtered by the audit policy (`audit/policy.yaml`). Events for `mark` and `wayne` are recorded at `RequestResponse` level (includes request and response bodies); all other users at `Metadata` level.

Read the audit log from the control plane:

**Linux:**

```bash
docker exec rbac-audit-control-plane cat /var/log/kube-audit/audit.log | jq 'select(.user.username == "mark")'
docker exec rbac-audit-control-plane cat /var/log/kube-audit/audit.log | jq 'select(.user.username == "wayne")'
```

**Windows:**

```ps1
docker exec rbac-audit-control-plane cat /var/log/kube-audit/audit.log | Select-String "mark"
docker exec rbac-audit-control-plane cat /var/log/kube-audit/audit.log | Select-String "wayne"
```

> **Tip:** `Select-String "mark"` also matches `allowWatchBookmarks`. For exact user matches, use `Select-String '"username":"mark"'`.

Example fields to trace per user:

- `user.username` — the authenticated user (`mark` / `wayne`)
- `user.groups` — groups from the certificate (`developers` / `devops`)
- `verb` — `get`, `list`, `delete`, etc.
- `objectRef.resource` / `objectRef.namespace` — what was accessed
- `responseStatus.code` — `200` allowed, `403` denied
- `timestamp` — when the request happened

Generate some activity, then check the log:

**Linux:**

```bash
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig get pods -n development
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig get pods -n production
docker exec rbac-audit-control-plane cat /var/log/kube-audit/audit.log | jq 'select(.user.username == "mark") | {timestamp, verb, resource: .objectRef.resource, namespace: .objectRef.namespace, code: .responseStatus.code}'
```

**Windows:**

```ps1
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig get pods -n development
kubectl --kubeconfig=kubeconfigs/developers/mark.kubeconfig get pods -n production
docker exec rbac-audit-control-plane cat /var/log/kube-audit/audit.log | Select-String "mark"
```

### 9. Cleanup

**Linux:**

```bash
kind delete cluster --name rbac-audit
```

**Windows:**

```ps1
kind delete cluster --name rbac-audit
```
