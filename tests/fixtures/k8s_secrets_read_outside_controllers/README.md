# Fixtures: k8s_secrets_read_outside_controllers

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` and
`example.internal` names, and made-up audit IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/person_reads_secret.jsonl` | fire | A person reading an application's Secret |
| `fires/workload_lists_secrets.jsonl` | fire | A workload's service account listing its namespace's Secrets |
| `fires/namespaced_watch.jsonl` | fire | A workload watching its namespace's Secrets: a watch starts by sending every one |
| `fires/cluster_wide_watch.jsonl` | fire | An unknown service account watching Secrets across every namespace |
| `quiet/supervisor_watch.jsonl` | quiet | k3s's supervisor watching Secrets cluster-wide, which it does all day |
| `quiet/kubelet_get.jsonl` | quiet | The kubelet reading a Secret for a pod it runs |
| `quiet/namespace_controller.jsonl` | quiet | The namespace-controller listing Secrets in a namespace being deleted |
