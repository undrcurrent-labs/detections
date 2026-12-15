# Fixtures: k8s_anonymous_access

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` and
`example.internal` names, and made-up audit IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/cluster_admin_to_anonymous.jsonl` | fire | cluster-admin bound to system:anonymous |
| `fires/view_to_every_authenticated.jsonl` | fire | The view role bound to every authenticated identity |
| `fires/edit_to_every_service_account.jsonl` | fire | The edit role bound to every service account in the cluster |
| `fires/anonymous_request_allowed.jsonl` | fire | An anonymous request the API answered (200) |
| `quiet/anonymous_request_refused.jsonl` | quiet | An anonymous request refused (403) |
| `quiet/apiserver_bootstrap_discovery.jsonl` | quiet | The API server's bootstrap binding of the discovery role to system:authenticated |
| `quiet/named_subject.jsonl` | quiet | A role bound to one named service account |
