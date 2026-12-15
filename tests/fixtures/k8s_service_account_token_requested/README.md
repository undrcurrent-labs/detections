# Fixtures: k8s_service_account_token_requested

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` and
`example.internal` names, and made-up audit IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/kubectl_create_token.jsonl` | fire | kubectl create token for the local-path-provisioner's service account, asked to live a day |
| `fires/pod_steals_token.jsonl` | fire | A workload's own service account requesting a token over the API with curl |
| `quiet/kubelet_projected_token.jsonl` | quiet | The kubelet fetching a pod's projected token (3607 seconds, bound to the pod) |
| `quiet/controller_manager_own_token.jsonl` | quiet | The controller manager fetching a token for one of its controllers |
