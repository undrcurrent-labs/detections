# Fixtures: k8s_job_or_cronjob_changed

Kubernetes audit events (`audit.k8s.io/v1`, one JSON object per line) in the shape the k3s
API server writes them. Synthetic: written from the real events' shape in the lab's audit log
(user names, verbs, stages, response codes), with made-up IDs and RFC 5737 addresses.

| File | Expect | What it is |
|---|---|---|
| `fires/cronjob_created.jsonl` | fire | A person creates a CronJob |
| `fires/cronjob_patched_by_workload.jsonl` | fire | A workload's service account changes an existing CronJob's image |
| `fires/job_created.jsonl` | fire | A one-off Job created in kube-system |
| `quiet/scheduled_run.jsonl` | quiet | The cronjob-controller creating the Job for a scheduled run |
| `quiet/status_update.jsonl` | quiet | A person updating a Job's status subresource: bookkeeping, not a change to what runs |
| `quiet/job_controller.jsonl` | quiet | The job-controller updating a Job it manages |
| `quiet/ttl_cleanup.jsonl` | quiet | The ttl-after-finished-controller deleting a finished Job |
| `quiet/namespace_teardown.jsonl` | quiet | k3s's namespace-controller sweeping a deleted namespace's Jobs and CronJobs, as on 2026-12-13 |
| `quiet/list_cronjobs.jsonl` | quiet | kubectl get cronjobs |
