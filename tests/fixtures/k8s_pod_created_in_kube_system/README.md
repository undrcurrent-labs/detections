# Fixtures: k8s_pod_created_in_kube_system

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line) in the shape the k3s
API server writes them. Synthetic: written from the real events' shape in the lab's audit log
(user names, verbs, stages, response codes), with made-up IDs and RFC 5737 addresses.

| File | Expect | What it is |
|---|---|---|
| `fires/lookalike_pod.jsonl` | fire | A person creates a pod named like a system pod (kube-proxy-bv61v) in kube-system |
| `fires/stolen_service_account.jsonl` | fire | A workload's service account, from another namespace, creates a pod in kube-system |
| `quiet/replicaset_controller.jsonl` | quiet | coredns pod started by the replicaset-controller after a rollout: the most common kube-system pod creation here |
| `quiet/local_path_helper.jsonl` | quiet | k3s local-path-provisioner helper pod for a new volume |
| `quiet/scheduler_binding.jsonl` | quiet | The scheduler binding a kube-system pod to the node: a create on pods/binding, not a new pod |
| `quiet/pod_in_other_namespace.jsonl` | quiet | A person creates an ordinary pod in their own namespace |
