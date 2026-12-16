# detections

Detection content for a cloud-native detection lab. Rules are version-controlled here,
unit-tested in CI against synthetic telemetry, and reconciled into a live detection engine
by Flux.

Focus: **emerging threats** in cloud, identity, CI/CD, container, and AI/agent attack surface.

## Why three rule languages

Detection logic has different expressiveness requirements, and one rule format cannot cover
all of them.

| Tier | Language | Catches | Runs on |
|---|---|---|---|
| Portable | Sigma YAML | Single-event patterns, CVE coverage | rsigma |
| Analytical | SQL | Baselines, first-seen, rare-value, joins, windows | ClickHouse |
| Runtime | eBPF policies | Syscall, process, network, file at kernel level | Falco / Tetragon |

Sigma matches patterns on single events: no joins or behavioral baselines. *"This identity
authenticated from a country not seen for it in 90 days"* is trivial in SQL and structurally
impossible in Sigma. Hence the tiers.

All three emit into one OCSF-normalized alerts table.

## Layout

Rules are grouped into detection packs, the same packs the platform overview shows. Sigma
and SQL each keep their own tree, because each engine loads its own folder.

    rules/sigma/cloud/workload/        Risky workloads, such as privileged pods (Kubernetes audit log)
    rules/sigma/cloud/control-plane/   Cloud and Kubernetes API and identity actions: RBAC grants, tokens, Secrets, impersonation, events deleted, admission changes
    rules/sigma/cloud/data-layer/      Storage and database access (planned)
    rules/sigma/ci-cd/                 CI/CD and source control: GitHub audit log, supply chain
    rules/sigma/identity/              Identity and access: identity provider events (Keycloak, each rule naming its Okta equivalent)
    rules/sigma/emerging-threats/      AI agents, CVE and campaign-specific coverage
    rules/sql/ci-cd/                   CI/CD and source control, as ClickHouse queries
    rules/sql/identity/                Identity and access, as ClickHouse queries: spray, success after failures, new address
    rules/sql/cloud/                   Kubernetes and Keycloak role state, as ClickHouse queries: new powerful grants, unaudited bindings, dormant service accounts
    rules/sql/canaries/                Validation canaries that prove the live path daily
    rules/ebpf/                        Runtime pack: Falco / Tetragon policies
    tests/fixtures/<rule>/             Synthetic events every rule is tested against
    intel/                             Emerging-threats bot: weekly draft PRs from CISA KEV + SigmaHQ
    coverage/                          ATT&CK Navigator layer: what the rules cover, and what is proven live

## Testing

Every rule ships with fixtures: events it **must** fire on, and events it **must not**.
CI evaluates rules directly against those fixtures, so "will this rule actually fire?" is
answered on every pull request with no SIEM running.

A SQL rule may use these runner parameters: `{since}` and `{until}`, the window of rows to judge
by arrival, and `{lab_host:String}`, the lab host's own name, for a rule that must pin itself to it
(the detection canary). The runner passes others to fill in the alert it writes; rules don't use
them. The repo doesn't spell the host's name; tests pass `lab-host`.

## CVE tags

A rule that detects exploitation of one specific CVE names it with a tag in SigmaHQ's form,
`cve.YYYY-NNNN` (lower case, a dot, the year, a dash, the number):

    tags:                                          # Sigma rule
      - attack.t1190
      - cve.2021-44228

    -- tags: attack.initial-access, attack.t1190, cve.2021-44228    (SQL rule header)

A SQL rule's tags must all be on its single `-- tags:` line; the checker fails a header that
continues them on the next line.

Tag only a rule written for that exact CVE, never a behavioural rule that would merely catch
it along with everything else. The tag is what counts as exact coverage of a CVE on CISA's
KEV list, as opposed to coverage of its ATT&CK technique only.

CI checks it: `scripts/check_cve_tags.py` fails any tag that starts with `cve` and is not in
that form, on every pull request. On pull requests that touch `rules/`, it also asks the CVE
Program's API (`--online`) that each tagged CVE exists and is PUBLISHED.

## Fixtures are synthetic, always

Real telemetry carries account IDs, ARNs, tenancy OCIDs, home IPs, email addresses, and
occasionally tokens that got logged in a request parameter. None of it belongs in a public
repo, and git history is effectively permanent.

Fixtures use synthetic identifiers only:

| Field | Use |
|---|---|
| AWS account | `111111111111` |
| IP addresses | RFC5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| Email | `example.com` |
| Hostnames | `example.com`, `example.internal` |

`tests/lint_fixtures.py` enforces this in CI and in a pre-commit hook. It blocks the merge,
not just warns.

## This repo holds no credentials

By design. CI does linting and rule evaluation only: neither needs access to anything.
Deployment is **pull-based**: the private infrastructure repo reconciles merged rules on an
interval. A public repo that accepts pull requests must never hold a token that can write
into a detection engine.

## Contributing

Pull requests welcome. CI runs on `pull_request` and requires approval for first-time
contributors.

## License

MIT, except rules imported from SigmaHQ: those stay under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), with the source
noted at the top of each rule and the original authors kept in its author field.

## House style

No em dashes: use a colon, comma, period or parentheses. Write "no X or Y", never "no X, no Y".
