# Fixtures: keycloak_login_after_failures

Rows of `logs.identity`, reduced to the columns the rule reads (one JSON object per line). Made
on a throwaway Keycloak 26.8.2 on a GitHub runner by the lab's capture driver, then scrubbed:
every id is a made-up UUID. Users are `example.com`, addresses RFC5737. `ingested_at` is the
event time plus two seconds.

| File | Expect | What it is |
|---|---|---|
| `fires/four_failures_then_success.jsonl` | fire | carol: four wrong passwords, then a success, seconds apart |
| `quiet/failures_then_lockout.jsonl` | quiet | dave: wrong passwords until the lock, and no success |
