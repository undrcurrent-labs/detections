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
-- Matches on the unit, which journald sets itself (_SYSTEMD_UNIT, mapped to `unit` by Vector),
-- not on the syslog tag: any local user can send a line under any tag. Also pinned to the lab
-- host, whose name the runner passes as {lab_host}, so a canary line from another host that ships
-- its journal can't stand in for the lab host's own.
--
-- Contract for SQL rules (the runner relies on it):
--   * reads only rows that arrived in [{since}, {until}) by ingested_at, so each row is judged once
--   * returns: timestamp, summary, matched (JSON string), event (string)
--
-- False positives:
--   * none expected: only the canary unit runs as lab-canary-detect.service. A forged line under
--     the tag alone does not match. A forged line still travels the same pipeline, so it cannot
--     make a broken pipeline look healthy.

SELECT
    timestamp,
    concat('detection canary from ', host) AS summary,
    toJSONString(map('host', host, 'marker', message)) AS matched,
    raw AS event
FROM logs.journald
WHERE ingested_at >= {since:DateTime64(3)} AND ingested_at < {until:DateTime64(3)}
  AND host = {lab_host:String}
  AND unit = 'lab-canary-detect.service'
  AND syslog_identifier = 'lab-canary-detect'
  AND startsWith(message, 'LAB-CANARY-DETECTION ')
