# Fixtures: k8s_admission_webhook_changed

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line) in the shape the k3s
API server writes them. Synthetic: written from the real events' shape in the lab's audit log
(user names, verbs, stages, response codes), with made-up IDs and RFC 5737 addresses.

| File | Expect | What it is |
|---|---|---|
| `fires/mutating_webhook_created.jsonl` | fire | A person registers a mutating webhook that sees every pod creation |
| `fires/policy_binding_deleted.jsonl` | fire | A ValidatingAdmissionPolicyBinding deleted: an in-process policy check switched off, no webhook involved |
| `fires/validating_webhook_deleted.jsonl` | fire | A workload's service account deletes a validating webhook: a policy check switched off |
| `quiet/list_webhooks.jsonl` | quiet | kubectl get mutatingwebhookconfigurations: reading them |
| `quiet/read_one_policy.jsonl` | quiet | kubectl get validatingadmissionpolicy require-labels: reading one |
