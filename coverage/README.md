# ATT&CK coverage

`attack-navigator-layer.json` maps every live ATT&CK-tagged rule in this repo to MITRE ATT&CK
Enterprise v20.1 (the detection canary has no technique, so it is left out), for the platforms the lab watches: Linux, Containers, SaaS and PRE (pre-attack).

| Colour | Score | Means |
|---|---|---|
| Teal | 3 | Proven to fire live: the lab's Sigma canary (kept in the private infrastructure repo) creates a privileged pod every morning, and this rule has fired on it daily since 2026-12-13 |
| Light teal | 2 | Passes CI tests on attack and benign fixtures, not yet seen live |

To view it, open the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/),
choose **Open Existing Layer**, then **Upload from local**, and pick the file.

Today: 7 of the 194 parent techniques in that filtered matrix are covered, 2 of them
proven live (T1610 Deploy Container, T1611 Escape to Host).

Technique names, tactics and platforms come from MITRE's official
[`enterprise-attack.json`](https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack),
release 20.1. In that release T1562 Impair Defenses is revoked and replaced by
[T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), under the Defense
Impairment tactic, which is why `main_push_without_pr.sql` now carries T1685.

Update the layer whenever a rule's tags change or a rule is first seen firing live.
