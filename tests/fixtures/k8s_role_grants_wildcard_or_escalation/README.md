# Fixtures: k8s_role_grants_wildcard_or_escalation

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line), shaped like the k3s API
server's. All synthetic: documentation IPs (`192.0.2.0/24`), `example.com` and
`example.internal` names, and made-up audit IDs.

| File | Expect | What it is |
|---|---|---|
| `fires/everything_role.jsonl` | fire | A ClusterRole whose second rule grants every verb on every resource |
| `fires/bind_and_escalate.jsonl` | fire | A Role granting bind and escalate on RBAC objects |
| `fires/impersonate_patched_in.jsonl` | fire | impersonate patched into the built-in view role by a person |
| `fires/aggregation_role_created.jsonl` | fire | An empty ClusterRole whose aggregation rule selects the built-in roles |
| `fires/aggregation_controller_fills_custom_role.jsonl` | fire | The aggregation controller filling that custom role with `*`: only admin, edit and view are left out for it |
| `quiet/ordinary_role.jsonl` | quiet | The research scenario's pod-runner role: create, get and list on pods |
| `quiet/aggregation_controller.jsonl` | quiet | The aggregation controller rewriting the built-in admin role, which includes impersonate on service accounts |
