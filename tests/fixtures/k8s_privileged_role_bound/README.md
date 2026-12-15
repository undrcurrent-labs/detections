# Fixtures: k8s_privileged_role_bound

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` and
`example.internal` names, and made-up audit IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/cluster_admin_to_service_account.jsonl` | fire | A ClusterRoleBinding granting cluster-admin to a workload's service account |
| `fires/subject_patched_into_admin_binding.jsonl` | fire | A patch adding a user to an existing admin binding; only the stored binding names the role (roleRef cannot change) |
| `fires/edit_role_bound.jsonl` | fire | The edit role bound to a service account |
| `fires/escalation_refused.jsonl` | fire | Allowed by the authorizer, then refused (403) by RBAC's escalation check: the body is kept |
| `fires/bind_forbidden_no_body.jsonl` | fire | Refused by the authorizer (403): logged without a body, so the role is unknown |
| `quiet/apiserver_bootstrap.jsonl` | quiet | The API server's own bootstrap binding of cluster-admin to system:masters |
| `quiet/view_role_bound.jsonl` | quiet | A read-only view role bound to a service account |
