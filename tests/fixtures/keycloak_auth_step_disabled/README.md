# Fixtures: keycloak_auth_step_disabled

Keycloak events as the lab's Vector parser writes them to `logs.identity` and sends to rsigma
(one JSON object per line, `raw` left out). Made on a throwaway Keycloak 26.8.2 on a GitHub
runner by the lab's capture driver, then scrubbed: every id is a made-up UUID, token and session
ids are removed. Users are `example.com`, addresses RFC5737.

| File | Expect | What it is |
|---|---|---|
| `fires/conditional_2fa_disabled.jsonl` | fire | The browser flow's Conditional 2FA step set to DISABLED |
| `quiet/conditional_2fa_required.jsonl` | quiet | The same event, edited to REQUIRED |
| `fires/step_deleted.jsonl` | fire | A sign-in flow step deleted (the event edited to a DELETE) |
