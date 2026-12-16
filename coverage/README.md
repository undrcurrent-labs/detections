# ATT&CK coverage

`attack-navigator-layer.json` maps every live ATT&CK-tagged rule in this repo to MITRE ATT&CK
Enterprise v20.1 (the detection canary has no technique, so it is left out), for the platforms the lab watches: Linux, Containers, SaaS, Identity Provider and PRE (pre-attack).

| Colour | Score | Means |
|---|---|---|
| Teal | 3 | Proven to fire live: the lab's Sigma canary (kept in the private infrastructure repo) creates a privileged pod every morning, and this rule has fired on it daily since 2026-12-13 |
| Light teal | 2 | Passes CI tests on attack and benign fixtures, not yet seen live |

To view it, open the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/),
choose **Open Existing Layer**, then **Upload from local**, and pick the file.

Today: 17 of the 195 parent techniques in that filtered matrix are covered, 2 of them
proven live (T1610 Deploy Container, T1611 Escape to Host). Five come from the Kubernetes audit
rules tuned from SigmaHQ on 2026-12-15: T1609, T1036 (via T1036.005), T1053 (via T1053.007),
T1070 and T1552 (via T1552.007). The Kubernetes RBAC rules of the same day add T1098 (via
T1098.006 Additional Container Cluster Roles) and T1528 Steal Application Access Token, and
reach T1078 and T1552.007 again from the Kubernetes side. The Keycloak identity rules of the same
day add T1110 Brute Force (spraying and guessing), T1556 Modify Authentication Process (via
T1556.006, a second factor removed) and T1136 Create Account (via T1136.003, a new client with a
service account), and reach T1098 and T1078 from the identity provider. Adding
them also added the Identity Provider platform to the filter, which brings one more parent
technique into the matrix (T1484 Domain or Tenant Policy Modification, not covered). The RBAC state rules of
2026-12-16 read a daily snapshot of who holds which role: they reach T1098 again (a powerful grant new
this week, a binding with no audit record) and add T1078.004 Cloud Accounts (a service account used
after 30 quiet days). No new parent technique.

Technique names, tactics and platforms come from MITRE's official
[`enterprise-attack.json`](https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack),
release 20.1. In that release T1562 Impair Defenses is revoked and replaced by
[T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), under the Defense
Impairment tactic, which is why `main_push_without_pr.sql` now carries T1685.

Update the layer whenever a rule's tags change or a rule is first seen firing live.
