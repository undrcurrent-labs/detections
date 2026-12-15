# Fixtures: keycloak_client_with_service_account_created

Keycloak events as the lab's Vector parser writes them to `logs.identity` and sends to rsigma
(one JSON object per line, `raw` left out). Made on a throwaway Keycloak 26.8.2 on a GitHub
runner by the lab's capture driver, then scrubbed: every id is a made-up UUID, token and session
ids are removed. Users are `example.com`, addresses RFC5737.

| File | Expect | What it is |
|---|---|---|
| `fires/build_bot_created.jsonl` | fire | Client build-bot created with its service account on |
| `quiet/browser_client_created.jsonl` | quiet | The same event, edited to a browser sign-in client with no service account |
