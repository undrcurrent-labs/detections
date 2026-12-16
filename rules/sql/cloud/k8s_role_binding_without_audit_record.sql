-- id: 0040d2e2-fa50-4f8f-8c35-40bf712cbd03
-- title: Kubernetes Role Binding Exists With No Audit Record Of Its Creation
-- level: high
-- tags: attack.persistence, attack.t1098
-- source: rbac_snapshot
-- author: watrwitchr
-- date: 2026-12-16
--
-- A role binding in today's snapshot was created while the audit log was recording, yet the
-- audit log holds no successful create, update or patch of it. Every binding made through the
-- API is audited, so one without a record was written around the API (straight into the
-- datastore, which k3s keeps on the node) or while auditing was switched off. Either way someone
-- had the node, not just credentials.
--
-- Only bindings created after the audit log's first record plus an hour, and more than an hour
-- before the snapshot (audit records arrive within seconds; the hour is slack), and less than
-- 85 days ago (the audit log keeps 90). Keycloak grants are out of scope: its admin events are
-- in logs.identity and a separate check.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on snapshot rows taken in [{since}, {until}), so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- Replayed on 16 Dec 2026 against this lab's 73 live grants: 0 hits. Every binding has its
-- create in the audit log, which began two seconds before the first binding was made.
--
-- False positives:
--   * an audit gap: a Vector or ClickHouse outage dropped the record. The pipeline's quiet-source
--     check fires for that window too; triage compares the two times
--   * k3s restoring a binding from its own manifests at start, if it ever writes them directly

SELECT
    t.taken_at AS timestamp,
    concat(t.binding_kind, ' ', t.binding, ' (', t.role, ' to ', t.subject_kind, ' ', t.subject,
           ') was created ', toString(t.created), ' but the audit log has no record of it') AS summary,
    toJSONString(map('binding', t.binding, 'created', toString(t.created),
                     'key', concat(t.binding, '|', toString(t.created)))) AS matched,
    toJSONString(map('binding_kind', t.binding_kind, 'binding', t.binding, 'created', toString(t.created),
                     'subject_kind', t.subject_kind, 'subject', t.subject, 'role', t.role,
                     'powerful', toString(t.powerful), 'why', t.why)) AS event
FROM logs.rbac_snapshot AS t
WHERE t.taken_at >= {since:DateTime64(3)} AND t.taken_at < {until:DateTime64(3)}
  AND t.source = 'kubernetes'
  AND t.created > (SELECT min(timestamp) FROM logs.k8s_audit) + INTERVAL 1 HOUR
  AND t.created < t.taken_at - INTERVAL 1 HOUR
  AND t.created > t.taken_at - INTERVAL 85 DAY
  AND (if(t.binding_kind = 'RoleBinding', splitByChar('/', t.binding)[1], ''),
       if(t.binding_kind = 'RoleBinding', splitByChar('/', t.binding)[2], t.binding),
       if(t.binding_kind = 'RoleBinding', 'rolebindings', 'clusterrolebindings')) NOT IN (
      SELECT namespace, name, resource FROM logs.k8s_audit
      WHERE resource IN ('rolebindings', 'clusterrolebindings') AND verb IN ('create', 'update', 'patch')
        AND response_code < 300 AND stage = 'ResponseComplete')
  AND concat(t.binding, '|', toString(t.created)) NOT IN (
      SELECT JSONExtractString(matched, 'key') FROM logs.alerts
      WHERE rule_id = '0040d2e2-fa50-4f8f-8c35-40bf712cbd03')
LIMIT 1 BY t.binding, t.created
