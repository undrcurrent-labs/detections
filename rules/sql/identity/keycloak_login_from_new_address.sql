-- id: 7c5a3e82-1f4b-4d96-8e07-b3a6f2d9c541
-- title: Keycloak Sign-In From An Address New For That User
-- level: medium
-- tags: attack.initial-access, attack.t1078
-- source: identity
-- author: watrwitchr
-- date: 2026-12-15
--
-- A user signed in from an address they have not signed in from in the last 30 days, and they
-- do have sign-ins in that time (a user's very first sign-in is not judged). A stolen password
-- is used from the thief's address, not the owner's, so a new address is the first place a
-- working stolen credential shows.
--
-- In this lab every sign-in comes from a tailnet device, each with its own address, so this
-- fires for real on a new device. Country, impossible travel and anonymizer variants need
-- addresses this lab cannot produce: those come from the labelled synthetic generator.
--
-- Okta equivalent: user.session.start with outcome SUCCESS from a client.ipAddress not seen for
-- that actor.alternateId in 30 days.
--
-- Why SQL, not Sigma: it compares each sign-in with the user's history. History is read by when
-- it arrived (31 days) and judged by when it happened (the 30 days before the sign-in).
--
-- Contract for SQL rules (the runner relies on it):
--   * fires only on rows that arrived in [{since}, {until}) by ingested_at, so each is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * a new device, a new home connection or a phone on mobile data
--   * a user whose address changes daily: tune by allowlisting their range, not by raising a threshold

SELECT
    s.timestamp AS timestamp,
    concat(s.username, ' signed in from ', s.src_ip, ', new for them in 30 days (known: ',
           arrayStringConcat(groupUniqArray(h.src_ip), ', '), ')') AS summary,
    toJSONString(map('username', s.username, 'actor_id', s.actor_id, 'src_ip', s.src_ip,
                     'key', concat(s.actor_id, '|', s.src_ip, '|', toString(toDate(s.timestamp))))) AS matched,
    toJSONString(map('username', s.username, 'client_id', s.client_id, 'realm', s.realm,
                     'src_ip', s.src_ip, 'timestamp', toString(s.timestamp))) AS event
FROM
(
    SELECT timestamp, actor_id, username, src_ip, client_id, realm
    FROM logs.identity
    WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
      AND source = 'keycloak' AND event_type = 'LOGIN' AND actor_id != '' AND src_ip != ''
) AS s
INNER JOIN
(
    SELECT actor_id, timestamp AS ts, src_ip
    FROM logs.identity
    WHERE ingested_at >= {since:DateTime64(3)} - INTERVAL 31 DAY AND ingested_at < {until:DateTime64(3)}
      AND source = 'keycloak' AND event_type = 'LOGIN' AND actor_id != ''
) AS h ON h.actor_id = s.actor_id
WHERE h.ts < s.timestamp AND h.ts >= s.timestamp - INTERVAL 30 DAY
GROUP BY s.timestamp, s.actor_id, s.username, s.src_ip, s.client_id, s.realm
HAVING countIf(h.src_ip = s.src_ip) = 0
   AND concat(s.actor_id, '|', s.src_ip, '|', toString(toDate(s.timestamp))) NOT IN (
       SELECT JSONExtractString(matched, 'key') FROM logs.alerts
       WHERE rule_id = '7c5a3e82-1f4b-4d96-8e07-b3a6f2d9c541')
