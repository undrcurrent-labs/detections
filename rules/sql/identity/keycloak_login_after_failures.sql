-- id: 2b7f4e19-6c3d-4a8e-b5f1-0d9a7c2e4b63
-- title: Keycloak Sign-In Succeeds After Repeated Wrong Passwords
-- level: high
-- tags: attack.credential-access, attack.t1110.001, attack.initial-access, attack.t1078
-- source: identity
-- author: watrwitchr
-- date: 2026-12-15
--
-- A user signed in after three or more wrong-password failures for the same account in the 15
-- minutes before. Either the user remembered, or a guess worked. The second is what brute-force
-- protection exists to stop, and a rule on failures alone cannot see it.
--
-- Okta equivalent: user.session.start, outcome FAILURE three or more times, then SUCCESS, for the
-- same actor.alternateId.
--
-- Why SQL, not Sigma: it joins each success to the failures before it.
--
-- Fires once per successful sign-in. Keyed on the account id, so a renamed user is still one
-- user. The failures' addresses are in the summary: failures from one address and a success from
-- another is the more suspicious shape.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on rows that arrived in [{since}, {until}) by ingested_at, so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * a user who forgot a recently changed password, then got it right

SELECT
    s.timestamp AS timestamp,
    concat(s.username, ' signed in from ', s.src_ip, ' after ', toString(count()),
           ' wrong passwords (from ', arrayStringConcat(groupUniqArray(f.src_ip), ', '), ')') AS summary,
    toJSONString(map('username', s.username, 'actor_id', s.actor_id, 'src_ip', s.src_ip,
                     'failures', toString(count()),
                     'key', concat(s.actor_id, '|', toString(s.timestamp)))) AS matched,
    toJSONString(map('username', s.username, 'client_id', s.client_id, 'realm', s.realm,
                     'src_ip', s.src_ip, 'timestamp', toString(s.timestamp))) AS event
FROM
(
    SELECT timestamp, actor_id, username, src_ip, client_id, realm
    FROM logs.identity
    WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
      AND source = 'keycloak' AND event_type = 'LOGIN' AND actor_id != ''
) AS s
INNER JOIN
(
    SELECT actor_id, timestamp AS ts, src_ip
    FROM logs.identity
    WHERE timestamp >= {since:DateTime64(3)} - INTERVAL 15 MINUTE
      AND source = 'keycloak' AND event_type = 'LOGIN_ERROR'
      AND error = 'invalid_user_credentials' AND actor_id != ''
) AS f ON f.actor_id = s.actor_id
WHERE f.ts < s.timestamp AND f.ts >= s.timestamp - INTERVAL 15 MINUTE
GROUP BY s.timestamp, s.actor_id, s.username, s.src_ip, s.client_id, s.realm
HAVING count() >= 3
   AND concat(s.actor_id, '|', toString(s.timestamp)) NOT IN (
       SELECT JSONExtractString(matched, 'key') FROM logs.alerts
       WHERE rule_id = '2b7f4e19-6c3d-4a8e-b5f1-0d9a7c2e4b63')
