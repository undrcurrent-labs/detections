# Fixtures: keycloak_login_from_new_address

Rows of `logs.identity`, reduced to the columns the rule reads (one JSON object per line). Made
on a throwaway Keycloak 26.8.2 on a GitHub runner by the lab's capture driver, then scrubbed:
every id is a made-up UUID. Users are `example.com`, addresses RFC5737. `ingested_at` is the
event time plus two seconds.

| File | Expect | What it is |
|---|---|---|
| `fires/alice_from_new_address.jsonl` | fire | alice signs in from 198.51.100.10 (moved ten days back, as history), then from 192.0.2.77 |
| `quiet/alice_from_usual_address.jsonl` | quiet | alice signs in twice from the same address, ten days apart |
| `quiet/bob_first_ever_sign_in.jsonl` | quiet | bob's first sign-in: no history to judge against |
