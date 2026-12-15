# Fixtures: k8s_pod_created_in_kube_system

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line) in the shape the k3s
API server writes them. Synthetic: written from the real events' shape in the lab's audit log
(user names, verbs, stages, response codes), with made-up IDs and RFC 5737 addresses.

| File | Expect | What it is |
|---|---|---|
| `fires/lookalike_pod.jsonl` | fire | A person creates a pod named like a system pod (kube-proxy-bv61v) in kube-system |
| `fires/helper_name_wrong_user.jsonl` | fire | A pod named like a local-path helper, created by someone other than the provisioner |
| `fires/daemonset_created.jsonl` | fire | A DaemonSet created in kube-system by a person: a pod on every node, started by the controller |
| `fires/deployment_image_patched.jsonl` | fire | A workload's service account patches the coredns Deployment |
| `fires/stolen_service_account.jsonl` | fire | A workload's service account, from another namespace, creates a pod in kube-system |
| `quiet/replicaset_controller.jsonl` | quiet | coredns pod started by the replicaset-controller after a rollout: the most common kube-system pod creation here |
| `quiet/local_path_helper.jsonl` | quiet | k3s local-path-provisioner helper pod for a new volume |
| `quiet/daemonset_controller.jsonl` | quiet | The daemon-set-controller starting a DaemonSet's pod |
| `quiet/job_controller.jsonl` | quiet | The job-controller starting a Job's pod |
| `quiet/statefulset_controller.jsonl` | quiet | The statefulset-controller starting a StatefulSet's pod |
| `quiet/k3s_supervisor_manifest.jsonl` | quiet | k3s's supervisor applying its bundled coredns manifest, as it does at startup |
| `quiet/deployment_scaled.jsonl` | quiet | A Deployment scaled: the scale subresource, not a change to what runs |
| `quiet/scheduler_binding.jsonl` | quiet | The scheduler binding a kube-system pod to the node: a create on pods/binding, not a new pod |
| `quiet/pod_in_other_namespace.jsonl` | quiet | A person creates an ordinary pod in their own namespace |
