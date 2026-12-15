# Fixtures: k8s_impersonation_used

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` and
`example.internal` names, and made-up audit IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/as_cluster_admin_group.jsonl` | fire | A Secret read made as a service account in the system:masters group |
| `quiet/no_impersonation.jsonl` | quiet | The same read without impersonation |
