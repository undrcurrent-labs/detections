# Fixtures: keycloak_user_added_to_admin_group

Keycloak events as the lab's Vector parser writes them to `logs.identity` and sends to rsigma
(one JSON object per line, `raw` left out). Made on a throwaway Keycloak 26.8.2 on a GitHub
runner by the lab's capture driver, then scrubbed: every id is a made-up UUID, token and session
ids are removed. Users are `example.com`, addresses RFC5737.

| File | Expect | What it is |
|---|---|---|
| `fires/added_to_admins.jsonl` | fire | erin added to the admins group |
| `quiet/added_to_analysts.jsonl` | quiet | The same event, edited to the analysts group |
| `fires/added_to_admins_subgroup.jsonl` | fire | erin added to /admins/oncall, a subgroup (the event edited) |
