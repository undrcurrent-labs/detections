# Fixtures: retired_github_login_seen

Rows of `logs.github`, one JSON object per line. Synthetic: `example-repo`, a placeholder id.
`highdesertcoyote`, `wtrwtchr`, `wtrwitchr` and `water-witcher` are the retired names themselves, which is the point of the rule.

| File | Expect | What it is |
|---|---|---|
| `fires/squatter_forks_repo.jsonl` | fire | The retired login forks a repo |
| `fires/squatter_opens_pr_mixed_case.jsonl` | fire | Same login in different case (GitHub logins are case-insensitive) |
| `fires/misspelled_login_pushes.jsonl` | fire | `wtrwtchr`, a short-lived misspelling |
| `fires/old_org_name_forks.jsonl` | fire | `water-witcher`, the org's old name, registered by someone else |
| `quiet/renamed_owner.jsonl` | quiet | The owner under the new name |
| `quiet/actions_bot.jsonl` | quiet | GitHub Actions |
| `quiet/poll_row.jsonl` | quiet | The poller's own status row: no actor |
