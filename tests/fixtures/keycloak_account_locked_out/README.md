# Fixtures: keycloak_account_locked_out

Keycloak events as the lab's Vector parser writes them to `logs.identity` and sends to rsigma
(one JSON object per line, `raw` left out). Made on a throwaway Keycloak 26.8.2 on a GitHub
runner by the lab's capture driver, then scrubbed: every id is a made-up UUID, token and session
ids are removed. Users are `example.com`, addresses RFC5737.

| File | Expect | What it is |
|---|---|---|
| `fires/temporary_lockout.jsonl` | fire | dave locked after five wrong passwords |
| `quiet/refused_while_locked.jsonl` | quiet | dave's later attempts refused while locked (failures, not the lock itself) |
