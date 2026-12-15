-- id: 9e1d0c57-0a3f-4f7b-a9e2-5c64d1b0e8a1
-- title: Password Spray Against Keycloak From One Address
-- level: high
-- tags: attack.credential-access, attack.t1110.003
-- source: identity
-- author: watrwitchr
-- date: 2026-12-15
--
-- One address failed to sign in as five or more different usernames within an hour. A spray
-- tries one or two common passwords across many accounts to stay under each account's lockout,
-- so no single account looks attacked; only the source does. Unknown usernames count too: they
-- are stored as keyed hashes, so many guessed names are still many distinct names.
--
-- Okta equivalent: user.session.start with outcome FAILURE, counted by distinct
-- actor.alternateId per client.ipAddress.
--
-- Why SQL, not Sigma: it counts distinct usernames per address over a window.
--
-- The window is one hour of event time, ending at the newest failure from that address that
-- arrived in this run. So a gap in the runner (a wide {since}) does not widen it, and a backlog
-- that arrives late is judged by when it happened. Failures stored up to a day before this run
-- are read; an attack whose failures arrive more than a day apart is out of reach.
-- Fires at most once per address per clock hour of that newest failure.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on rows that arrived in [{since}, {until}) by ingested_at, so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * a shared address (a VPN or office NAT) where several people mistype at once
--   * a misconfigured integration retrying with a stale password for several accounts

SELECT
    a.last_ts AS timestamp,
    concat(a.src_ip, ' failed sign-in as ', toString(uniqExact(f.username)), ' usernames in ',
           a.realm, ' within an hour') AS summary,
    toJSONString(map('src_ip', a.src_ip, 'realm', a.realm,
                     'usernames', toString(uniqExact(f.username)),
                     'failures', toString(count()),
                     'key', concat(a.src_ip, '|', toString(toStartOfHour(a.last_ts))))) AS matched,
    toJSONString(map('src_ip', a.src_ip, 'first', toString(min(f.ts)),
                     'last', toString(a.last_ts))) AS event
FROM
(
    -- Each address with a failure that arrived in this run, anchored at its newest such failure.
    SELECT src_ip, realm, max(timestamp) AS last_ts
    FROM logs.identity
    WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
      AND source = 'keycloak' AND event_type = 'LOGIN_ERROR'
      AND error IN ('invalid_user_credentials', 'user_not_found') AND src_ip != ''
    GROUP BY src_ip, realm
) AS a
INNER JOIN
(
    SELECT src_ip, realm, username, timestamp AS ts
    FROM logs.identity
    WHERE ingested_at >= {since:DateTime64(3)} - INTERVAL 1 DAY AND ingested_at < {until:DateTime64(3)}
      AND source = 'keycloak' AND event_type = 'LOGIN_ERROR'
      AND error IN ('invalid_user_credentials', 'user_not_found') AND src_ip != ''
) AS f ON f.src_ip = a.src_ip AND f.realm = a.realm
WHERE f.ts > a.last_ts - INTERVAL 1 HOUR AND f.ts <= a.last_ts
GROUP BY a.src_ip, a.realm, a.last_ts
HAVING uniqExact(f.username) >= 5
   AND concat(a.src_ip, '|', toString(toStartOfHour(a.last_ts))) NOT IN (
       SELECT JSONExtractString(matched, 'key') FROM logs.alerts
       WHERE rule_id = '9e1d0c57-0a3f-4f7b-a9e2-5c64d1b0e8a1')
