-- id: 5b0f3c1e-7d2a-4c86-9e41-0a6f2d8b9c37
-- title: Detection Canary Seen
-- level: low
-- tags: lab.canary
-- source: journald
-- author: watrwitchr
-- date: 2026-12-13
--
-- Not a threat. Once a day the SIEM host writes one harmless marker line to its journal, and
-- this rule must catch it. The alert proves the whole chain works: journal, Vector, ClickHouse,
-- the rule runner and the alerts table. The lab's watchdog raises a finding when no canary alert
-- has fired for 26 hours, so a silently broken pipeline gets noticed.
--
-- Matches the marker's tag and fixed prefix only, written by the canary job on the SIEM host.
--
-- Contract for SQL rules (the runner relies on it):
--   * reads only rows that arrived in [{since}, {until}) by ingested_at, so each row is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * none by design: anyone able to write this line on the host could also keep the canary
--     green while the pipeline is broken, which hides an outage but exposes nothing

SELECT
    timestamp,
    concat('detection canary from ', host) AS summary,
    toJSONString(map('host', host, 'marker', message)) AS matched,
    raw AS event
FROM logs.journald
WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
  AND syslog_identifier = 'lab-canary-detect'
  AND startsWith(message, 'LAB-CANARY-DETECTION ')
