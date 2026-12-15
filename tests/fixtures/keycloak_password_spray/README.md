# Fixtures: keycloak_password_spray

Rows of `logs.identity`, reduced to the columns the rule reads (one JSON object per line). Made
on a throwaway Keycloak 26.8.2 on a GitHub runner by the lab's capture driver, then scrubbed:
every id is a made-up UUID. Users are `example.com`, addresses RFC5737. `ingested_at` is the
event time plus two seconds.

| File | Expect | What it is |
|---|---|---|
| `fires/nine_names_one_address.jsonl` | fire | One address, one password, nine usernames: six real users and three unknown (stored hashed) |
| `quiet/one_user_four_failures.jsonl` | quiet | Four failures for one user, then a success |
| `quiet/four_names_one_address.jsonl` | quiet | Four usernames from one address in two minutes: one under the threshold |
| `quiet/five_names_over_two_hours.jsonl` | quiet | Five usernames from one address, spread over two hours |
