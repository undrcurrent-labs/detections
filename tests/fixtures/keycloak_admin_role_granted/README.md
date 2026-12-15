# Fixtures: keycloak_admin_role_granted

Keycloak events as the lab's Vector parser writes them to `logs.identity` and sends to rsigma
(one JSON object per line, `raw` left out). Made on a throwaway Keycloak 26.8.2 on a GitHub
runner by the lab's capture driver, then scrubbed: every id is a made-up UUID, token and session
ids are removed. Users are `example.com`, addresses RFC5737.

| File | Expect | What it is |
|---|---|---|
| `fires/realm_admin_granted.jsonl` | fire | realm-admin granted to erin, and to the build-bot client's service account |
| `quiet/analyst_role_granted.jsonl` | quiet | The analyst realm role granted to bob |
| `fires/realm_admin_added_to_default_roles.jsonl` | fire | realm-admin added as a composite of another role (the grant edited to a role's composites path) |
| `quiet/manage_account_granted.jsonl` | quiet | manage-account, a default account role, granted (the grant edited) |
