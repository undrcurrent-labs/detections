-- id: 0040d2e2-fa50-4f8f-8c35-40bf712cbd03
-- title: Kubernetes Role Binding Exists With No Audit Record Of Its Creation
-- level: high
-- tags: attack.persistence, attack.t1098
-- source: rbac_snapshot
-- author: watrwitchr
-- date: 2026-12-16
--
-- A role binding in a new snapshot was created while the audit log was recording, yet the audit
-- log holds no successful create of it within 10 minutes of its creation time. Every binding made through the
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
--   * fires only on snapshot rows that arrived in [{since}, {until}) by ingested_at
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- Known misses: a binding whose subjects or role were edited straight in the datastore keeps its
-- creation time and its genuine create record, so it stays quiet. The new-powerful-grant rule
-- catches that edit when it hands out power.
--
-- Replayed against the lab's live bindings: 0 hits. Every binding has its create in the audit log.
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
FROM
(
    SELECT * FROM logs.rbac_snapshot
    WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
      AND source = 'kubernetes'
      AND created > (SELECT min(timestamp) FROM logs.k8s_audit) + INTERVAL 1 HOUR
      AND created < taken_at - INTERVAL 1 HOUR
      AND created > taken_at - INTERVAL 85 DAY
) AS t
LEFT JOIN
(
    SELECT namespace, name, resource, timestamp FROM logs.k8s_audit
    WHERE resource IN ('rolebindings', 'clusterrolebindings') AND verb = 'create'
      AND response_code < 300 AND stage = 'ResponseComplete'
) AS a
  ON a.namespace = if(t.binding_kind = 'RoleBinding', splitByChar('/', t.binding)[1], '')
 AND a.name = if(t.binding_kind = 'RoleBinding', splitByChar('/', t.binding)[2], t.binding)
 AND a.resource = if(t.binding_kind = 'RoleBinding', 'rolebindings', 'clusterrolebindings')
GROUP BY t.taken_at, t.binding_kind, t.binding, t.created, t.subject_kind, t.subject, t.role, t.powerful, t.why
-- The create must be this binding's own: within 10 minutes of its creation time, so an old
-- audited create of the same name doesn't vouch for a new one.
HAVING countIf(abs(dateDiff('second', a.timestamp, t.created)) <= 600) = 0
   AND concat(t.binding, '|', toString(t.created)) NOT IN (
      SELECT JSONExtractString(matched, 'key') FROM logs.alerts
      WHERE rule_id = '0040d2e2-fa50-4f8f-8c35-40bf712cbd03')
