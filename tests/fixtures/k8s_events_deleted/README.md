# Fixtures: k8s_events_deleted

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line) in the shape the k3s
API server writes them. Synthetic: written from the real events' shape in the lab's audit log
(user names, verbs, stages, response codes), with made-up IDs and RFC 5737 addresses.

| File | Expect | What it is |
|---|---|---|
| `fires/delete_all_events.jsonl` | fire | kubectl delete events --all: one deletecollection call |
| `fires/delete_one_event.jsonl` | fire | One event deleted through the events.k8s.io API |
| `quiet/namespace_teardown.jsonl` | quiet | k3s's namespace-controller sweeping a deleted namespace's events, as on 2026-12-13 |
| `quiet/list_events.jsonl` | quiet | kubectl get events: reading them |
