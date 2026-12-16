-- id: 5fe5504d-3733-421c-8f09-dbe49283daf0
-- title: Kubernetes Or Keycloak Subject Holds A Powerful Role It Did Not Hold Last Week
-- level: high
-- tags: attack.privilege-escalation, attack.persistence, attack.t1098
-- source: rbac_snapshot
-- author: watrwitchr
-- date: 2026-12-16
--
-- A subject (user, group or service account) holds a powerful grant in today's RBAC snapshot
-- that it did not hold in any snapshot of the 7 days before. Powerful is decided by the snapshot
-- job: cluster-admin, admin or edit; any role allowing every verb or resource, escalate, bind,
-- impersonate, reading Secrets, exec into pods, node proxy or minting tokens; in Keycloak, the
-- realm-management roles that run a realm and master's admin role.
--
-- The audit-log rules catch the grant as it is made. This one catches the result, whichever way
-- it was made: an aggregated ClusterRole that gained a rule, a group a user was added to in
-- Keycloak, a binding written while audit logging was off. It stays quiet until a week of
-- history exists, so the first snapshot is not one alert per grant.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on snapshot rows taken in [{since}, {until}), so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- No replay yet: the snapshot table has no history until the snapshot job is installed. On the
-- first real snapshot, 11 of 73 Kubernetes grants are powerful, and the 7-day rule keeps all 11
-- quiet until a week of snapshots exists.
--
-- False positives:
--   * a role the owner granted on purpose: the alert is the record that it happened
--   * a new controller or operator installed with its own powerful service account

SELECT
    t.taken_at AS timestamp,
    concat(t.subject_kind, ' ', t.subject, ' now holds ', t.role,
           if(t.scope = '', ' cluster-wide', concat(' in ', t.scope)), ' (', t.why, '), through ', t.binding,
           '; not held in the 7 days before') AS summary,
    toJSONString(map('source', t.source, 'subject', t.subject, 'role', t.role, 'scope', t.scope,
                     'key', concat(t.source, '|', t.subject, '|', t.role, '|', t.scope, '|', toString(t.snapshot_date)))) AS matched,
    toJSONString(map('source', t.source, 'binding_kind', t.binding_kind, 'binding', t.binding,
                     'subject_kind', t.subject_kind, 'subject', t.subject, 'role_kind', t.role_kind,
                     'role', t.role, 'scope', t.scope, 'why', t.why, 'snapshot_date', toString(t.snapshot_date))) AS event
FROM
(
    SELECT * FROM logs.rbac_snapshot
    WHERE taken_at >= {since:DateTime64(3)} AND taken_at < {until:DateTime64(3)} AND powerful = 1
) AS t
INNER JOIN
(
    SELECT source, subject, role, scope, powerful, snapshot_date
    FROM logs.rbac_snapshot
    WHERE taken_at >= {since:DateTime64(3)} - INTERVAL 8 DAY AND taken_at < {until:DateTime64(3)}
) AS h ON h.source = t.source
WHERE h.snapshot_date < t.snapshot_date AND h.snapshot_date >= t.snapshot_date - 7
GROUP BY t.taken_at, t.snapshot_date, t.source, t.binding_kind, t.binding, t.subject_kind, t.subject,
         t.role_kind, t.role, t.scope, t.why
HAVING countIf(h.subject = t.subject AND h.role = t.role AND h.scope = t.scope AND h.powerful = 1) = 0
   AND concat(t.source, '|', t.subject, '|', t.role, '|', t.scope, '|', toString(t.snapshot_date)) NOT IN (
       SELECT JSONExtractString(matched, 'key') FROM logs.alerts
       WHERE rule_id = '5fe5504d-3733-421c-8f09-dbe49283daf0')
