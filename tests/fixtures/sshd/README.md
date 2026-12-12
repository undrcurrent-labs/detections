# sshd sample events

Twelve synthetic sshd journal lines, one per message shape: accepted and failed logins,
invalid users, preauth disconnects, the max-attempts error, session open, daemon startup, and
one deliberately malformed line. Addresses are RFC 5737; the key fingerprint is fake.

These samples are for building and regression-testing an sshd parser, not a rule's fixtures:
the rule test runners look up `tests/fixtures/<rule>/`, so this folder is only linted. The
parser plan is in detection-lab's `docs/runbooks/001-journald-sshd.md`.
