-- id: 5fe5504d-3733-421c-8f09-dbe49283daf0
-- title: Kubernetes Or Keycloak Subject Holds A Powerful Role It Did Not Hold Last Week
-- level: high
-- tags: attack.privilege-escalation, attack.persistence, attack.t1098
-- source: rbac_snapshot
-- author: watrwitchr
-- date: 2026-12-16
--
-- A subject (user, group or service account) holds a powerful grant in a new RBAC snapshot that
-- it held in none of the 7 snapshots before it. Powerful is decided by the snapshot job:
-- cluster-admin, admin or edit; any role allowing every verb or resource, escalate, bind,
-- impersonate, reading Secrets, exec into pods, node proxy or minting tokens; in Keycloak, the
-- realm-management roles that run a realm and master's admin role.
--
-- The audit-log rules catch the grant as it is made. This one catches the result, whichever way
-- it was made: an aggregated ClusterRole that gained a rule, a group a user was added to in
-- Keycloak, a binding written while audit logging was off.
--
-- "The 7 snapshots before" are the 7 latest snapshot days of that source, looking back up to 90
-- days, not the 7 calendar days: after the job was down for a while, the first snapshot is
-- compared with the last ones before the outage, so a grant made during it still alerts. A
-- source's very first snapshot has nothing to compare with and stays quiet: it is the baseline.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on snapshot rows that arrived in [{since}, {until}) by ingested_at
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * a role the owner granted on purpose: the alert is the record that it happened
--   * a new controller or operator installed with its own powerful service account

SELECT
    t.taken_at AS timestamp,
    concat(t.subject_kind, ' ', t.subject, ' now holds ', t.role,
           if(t.scope = '', ' cluster-wide', concat(' in ', t.scope)), ' (', t.why, '), through ', t.binding,
           '; not held in the 7 snapshots before') AS summary,
    toJSONString(map('source', t.source, 'subject', t.subject, 'role', t.role, 'scope', t.scope,
                     'key', concat(t.source, '|', t.subject_kind, '|', t.subject, '|', t.role_kind, '|', t.role, '|',
                                   t.scope, '|', toString(t.snapshot_date)))) AS matched,
    toJSONString(map('source', t.source, 'binding_kind', t.binding_kind, 'binding', t.binding,
                     'subject_kind', t.subject_kind, 'subject', t.subject, 'role_kind', t.role_kind,
                     'role', t.role, 'scope', t.scope, 'why', t.why, 'snapshot_date', toString(t.snapshot_date))) AS event
FROM
(
    SELECT * FROM logs.rbac_snapshot
    WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)} AND powerful = 1
) AS t
INNER JOIN
(
    SELECT source, subject_kind, subject, role_kind, role, scope, powerful, snapshot_date
    FROM logs.rbac_snapshot
    WHERE ingested_at >= {since:DateTime64(3)} - INTERVAL 91 DAY AND ingested_at < {until:DateTime64(3)}
) AS h ON h.source = t.source
WHERE h.snapshot_date < t.snapshot_date AND h.snapshot_date >= t.snapshot_date - 90
GROUP BY t.taken_at, t.snapshot_date, t.source, t.binding_kind, t.binding, t.subject_kind, t.subject,
         t.role_kind, t.role, t.scope, t.why
HAVING length(arrayIntersect(
           groupArrayIf(h.snapshot_date, h.subject_kind = t.subject_kind AND h.subject = t.subject
                        AND h.role_kind = t.role_kind AND h.role = t.role AND h.scope = t.scope AND h.powerful = 1),
           arraySlice(arrayReverseSort(groupUniqArray(h.snapshot_date)), 1, 7))) = 0
   AND concat(t.source, '|', t.subject_kind, '|', t.subject, '|', t.role_kind, '|', t.role, '|', t.scope, '|',
              toString(t.snapshot_date)) NOT IN (
       SELECT JSONExtractString(matched, 'key') FROM logs.alerts
       WHERE rule_id = '5fe5504d-3733-421c-8f09-dbe49283daf0')
