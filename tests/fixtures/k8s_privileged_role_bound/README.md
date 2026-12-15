# Fixtures: k8s_privileged_role_bound

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` names and made-up audit
IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/cluster_admin_to_service_account.jsonl` | fire | A ClusterRoleBinding granting cluster-admin to a workload's service account |
| `fires/admin_patched_into_rolebinding.jsonl` | fire | A patch whose request names only the role; the stored binding shows it grants admin |
| `fires/refused_attempt.jsonl` | fire | A service account trying to bind itself cluster-admin and being refused (403) |
| `quiet/apiserver_bootstrap.jsonl` | quiet | The API server's own bootstrap binding of cluster-admin to system:masters |
| `quiet/view_role_bound.jsonl` | quiet | A read-only view role bound to a service account |
