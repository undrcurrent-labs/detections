# Fixtures: keycloak_second_factor_removed

Keycloak events as the lab's Vector parser writes them to `logs.identity` and sends to rsigma
(one JSON object per line, `raw` left out). Made on a throwaway Keycloak 26.8.2 on a GitHub
runner by the lab's capture driver, then scrubbed: every id is a made-up UUID, token and session
ids are removed. Users are `example.com`, addresses RFC5737.

| File | Expect | What it is |
|---|---|---|
| `fires/otp_credential_removed.jsonl` | fire | An admin deleted frank's one-time-code credential |
| `quiet/password_reset.jsonl` | quiet | An admin set a user's password (no factor touched) |
