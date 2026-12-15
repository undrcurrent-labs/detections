# Fixtures: k8s_exec_into_container

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line) in the shape the k3s
API server writes them. Synthetic: written from the real events' shape in the lab's audit log
(user names, verbs, stages, response codes), with made-up IDs and RFC 5737 addresses.

| File | Expect | What it is |
|---|---|---|
| `fires/websocket_exec_start.jsonl` | fire | Start of a kubectl exec over WebSocket (verb get, code 101): the shape every exec on this cluster has had |
| `fires/legacy_post_exec.jsonl` | fire | An older client's exec, sent as create |
| `fires/refused_exec.jsonl` | fire | An exec the API server refused (403): logged only at the end, still worth knowing |
| `fires/attach.jsonl` | fire | kubectl attach to a running container |
| `fires/kubectl_debug.jsonl` | fire | kubectl debug adding an ephemeral container to a running pod |
| `quiet/exec_stream_end.jsonl` | quiet | The closing record of the same exec (ResponseComplete, code 101): already alerted on at the start |
| `quiet/pod_logs.jsonl` | quiet | kubectl logs: reads output, runs nothing |
| `quiet/port_forward.jsonl` | quiet | kubectl port-forward: a different action, not a command |
