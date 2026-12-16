-- id: 63d58989-4330-41cd-87cc-e621b5fc8e11
-- title: Kubernetes Service Account Used Again After 30 Days Without A Call
-- level: medium
-- tags: attack.persistence, attack.defense-evasion, attack.t1078.004
-- source: k8s_audit
-- author: watrwitchr
-- date: 2026-12-16
--
-- A service account called the API after at least 30 days of silence. Workloads call the API
-- all the time, so a long-quiet account waking up is a token someone kept: from a deleted
-- workload, a leaked kubeconfig or a long-lived Secret token. Its first call after the gap is
-- what alerts, once per gap.
--
-- History is read by arrival (61 days) and judged by when the calls happened. An account first
-- seen in the window has no gap and does not fire; a brand-new account is a different question.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on rows that arrived in [{since}, {until}) by ingested_at, so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- Replayed over three weeks of the lab's audit log: 5 hits before the controller filter, all the
-- controller manager's identities waking for a node restart or a new namespace; 0 after.
--
-- False positives:
--   * a CronJob that runs monthly or less often: allowlist it by its service account
--   * a workload scaled to zero for a month and back

SELECT
    timestamp,
    concat(user, ' called the API (', verb, ' ', resource, if(namespace = '', '', concat(' in ', namespace)),
           ') after ', toString(dateDiff('day', prev, timestamp)), ' days without a call') AS summary,
    toJSONString(map('user', user, 'last_call', toString(prev),
                     'key', concat(user, '|', toString(prev)))) AS matched,
    toJSONString(map('user', user, 'verb', verb, 'resource', resource, 'namespace', namespace,
                     'response_code', toString(response_code), 'last_call', toString(prev),
                     'timestamp', toString(timestamp))) AS event
FROM
(
    SELECT timestamp, ingested_at, user, verb, resource, namespace, response_code,
           lagInFrame(timestamp, 1, toDateTime64(0, 3, 'UTC')) OVER
               (PARTITION BY user ORDER BY timestamp ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS prev
    FROM logs.k8s_audit
    WHERE ingested_at >= {since:DateTime64(3)} - INTERVAL 61 DAY AND ingested_at < {until:DateTime64(3)}
      AND timestamp >= {since:DateTime64(3)} - INTERVAL 62 DAY     -- lets ClickHouse skip old partitions
      AND startsWith(user, 'system:serviceaccount:')
      -- The controller manager's own identities act only when something happens (a node restarts,
      -- a namespace is created), so weeks of silence are normal for them. Their tokens live inside
      -- the k3s process: whoever holds one already holds the control plane.
      AND user NOT IN (
          SELECT concat('system:serviceaccount:kube-system:', arrayJoin([
              'attachdetach-controller', 'bootstrap-signer', 'certificate-controller',
              'clusterrole-aggregation-controller', 'cronjob-controller', 'daemon-set-controller',
              'deployment-controller', 'disruption-controller', 'endpoint-controller',
              'endpointslice-controller', 'endpointslicemirroring-controller',
              'ephemeral-volume-controller', 'expand-controller', 'generic-garbage-collector',
              'horizontal-pod-autoscaler', 'job-controller', 'legacy-service-account-token-cleaner',
              'namespace-controller', 'node-controller', 'persistent-volume-binder',
              'pod-garbage-collector', 'pv-protection-controller', 'pvc-protection-controller',
              'replicaset-controller', 'replication-controller', 'resourcequota-controller',
              'root-ca-cert-publisher', 'route-controller', 'service-account-controller',
              'service-controller', 'statefulset-controller', 'token-cleaner', 'ttl-after-finished-controller',
              'ttl-controller', 'validatingadmissionpolicy-status-controller'])))
)
WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
  AND prev > toDateTime64(0, 3, 'UTC') AND timestamp - INTERVAL 30 DAY > prev
  AND concat(user, '|', toString(prev)) NOT IN (
      SELECT JSONExtractString(matched, 'key') FROM logs.alerts
      WHERE rule_id = '63d58989-4330-41cd-87cc-e621b5fc8e11')
ORDER BY timestamp
LIMIT 1 BY user, prev
