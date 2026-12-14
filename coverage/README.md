# ATT&CK coverage

`attack-navigator-layer.json` maps every live rule in this repo to MITRE ATT&CK Enterprise
v20.1, for the platforms the lab watches: Linux, Containers, SaaS and PRE (pre-attack).

| Colour | Score | Means |
|---|---|---|
| Teal | 3 | Proven to fire live: a daily canary triggers the rule on the lab |
| Light teal | 2 | Passes CI tests on attack and benign fixtures, not yet seen live |

To view it, open the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/),
choose **Open Existing Layer**, then **Upload from local**, and pick the file.

Today: 7 of the 194 parent techniques in that filtered matrix are covered, 2 of them
proven live (T1610 Deploy Container, T1611 Escape to Host).

Update the layer whenever a rule's tags change or a rule is first seen firing live.
