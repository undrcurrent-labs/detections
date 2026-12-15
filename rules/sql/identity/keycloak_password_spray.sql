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
-- Fires at most once per address per clock hour (it skips an address and hour it has already
-- alerted on). The window looks back one hour from the newest failure, by event time.
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on rows that arrived in [{since}, {until}) by ingested_at, so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * a shared address (a VPN or office NAT) where several people mistype at once
--   * a misconfigured integration retrying with a stale password for several accounts

SELECT
    last_ts AS timestamp,
    concat(src_ip, ' failed sign-in as ', toString(names), ' usernames in ', realm,
           ' within an hour') AS summary,
    toJSONString(map('src_ip', src_ip, 'realm', realm, 'usernames', toString(names),
                     'failures', toString(failures), 'key', spray_key)) AS matched,
    toJSONString(map('src_ip', src_ip, 'first', toString(first_ts),
                     'last', toString(last_ts))) AS event
FROM
(
    -- Named last_ts, not timestamp: ClickHouse would read a timestamp alias in WHERE as the
    -- aggregate itself.
    SELECT
        src_ip,
        realm,
        min(timestamp)        AS first_ts,
        max(timestamp)        AS last_ts,
        uniqExact(username)   AS names,
        count()               AS failures,
        countIf(ingested_at >= {since:DateTime64(3)}) AS new_rows,
        concat(src_ip, '|', toString(toStartOfHour(max(timestamp)))) AS spray_key
    FROM logs.identity
    WHERE timestamp >= {since:DateTime64(3)} - INTERVAL 1 HOUR
      AND ingested_at < {until:DateTime64(3)}
      AND source = 'keycloak'
      AND event_type = 'LOGIN_ERROR'
      AND error IN ('invalid_user_credentials', 'user_not_found')
      AND src_ip != ''
    GROUP BY src_ip, realm
)
WHERE names >= 5
  AND new_rows > 0
  AND spray_key NOT IN (
      SELECT JSONExtractString(matched, 'key') FROM logs.alerts
      WHERE rule_id = '9e1d0c57-0a3f-4f7b-a9e2-5c64d1b0e8a1')
