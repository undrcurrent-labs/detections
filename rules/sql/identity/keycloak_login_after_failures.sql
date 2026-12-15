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
-- Only failures since the account's previous success count, so a second sign-in minutes later
-- does not alert again on the same failures. Failures are read by when they arrived (up to a day
-- before this run), and matched by when they happened, so a late backlog still lines up.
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
    timestamp,
    concat(username, ' signed in from ', src_ip, ' after ', toString(length(fresh)),
           ' wrong passwords (from ', arrayStringConcat(arrayDistinct(fresh_ips), ', '), ')') AS summary,
    toJSONString(map('username', username, 'actor_id', actor_id, 'src_ip', src_ip,
                     'failures', toString(length(fresh)),
                     'key', concat(actor_id, '|', toString(timestamp)))) AS matched,
    toJSONString(map('username', username, 'client_id', client_id, 'realm', realm,
                     'src_ip', src_ip, 'timestamp', toString(timestamp))) AS event
FROM
(
    SELECT
        s.timestamp AS timestamp, s.actor_id AS actor_id, s.username AS username,
        s.src_ip AS src_ip, s.client_id AS client_id, s.realm AS realm,
        -- the account's previous success in the 15 minutes, or 1970 when there is none
        maxIf(e.ts, e.event_type = 'LOGIN') AS last_ok,
        groupArrayIf((e.ts, e.ip), e.event_type = 'LOGIN_ERROR') AS fails,
        arrayFilter(x -> x.1 > last_ok, fails) AS fresh_pairs,
        arrayMap(x -> x.1, fresh_pairs) AS fresh,
        arrayMap(x -> x.2, fresh_pairs) AS fresh_ips
    FROM
    (
        SELECT timestamp, actor_id, username, src_ip, client_id, realm
        FROM logs.identity
        WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
          AND source = 'keycloak' AND event_type = 'LOGIN' AND actor_id != ''
    ) AS s
    INNER JOIN
    (
        SELECT actor_id, timestamp AS ts, event_type, src_ip AS ip
        FROM logs.identity
        WHERE ingested_at >= {since:DateTime64(3)} - INTERVAL 1 DAY AND ingested_at < {until:DateTime64(3)}
          AND source = 'keycloak' AND actor_id != ''
          AND (event_type = 'LOGIN'
               OR (event_type = 'LOGIN_ERROR' AND error = 'invalid_user_credentials'))
    ) AS e ON e.actor_id = s.actor_id
    WHERE e.ts < s.timestamp AND e.ts >= s.timestamp - INTERVAL 15 MINUTE
    GROUP BY s.timestamp, s.actor_id, s.username, s.src_ip, s.client_id, s.realm
)
WHERE length(fresh) >= 3
  AND concat(actor_id, '|', toString(timestamp)) NOT IN (
      SELECT JSONExtractString(matched, 'key') FROM logs.alerts
      WHERE rule_id = '2b7f4e19-6c3d-4a8e-b5f1-0d9a7c2e4b63')
