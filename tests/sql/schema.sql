-- The tables SQL rules read, reduced to the columns rules use. Loaded into clickhouse-local
-- for tests; the full definitions live in the lab's private infrastructure repo.

CREATE DATABASE IF NOT EXISTS logs;
CREATE DATABASE IF NOT EXISTS lab;

CREATE TABLE logs.auditd
(
    timestamp    DateTime64(3, 'UTC'),
    ingested_at  DateTime64(3, 'UTC'),
    record_type  LowCardinality(String),
    ses          UInt32,
    raw          String
) ENGINE = Memory;

CREATE TABLE lab.ssh_source_allowlist
(
    address  String,
    note     String
) ENGINE = Memory;

CREATE TABLE logs.github
(
    timestamp    DateTime64(3, 'UTC'),
    ingested_at  DateTime64(3, 'UTC'),
    kind         LowCardinality(String),
    repo         LowCardinality(String),
    id           String,
    actor        LowCardinality(String),
    action       LowCardinality(String),
    state        LowCardinality(String),
    title        String,
    detail       String
) ENGINE = Memory;

CREATE TABLE logs.journald
(
    timestamp          DateTime64(3, 'UTC'),
    ingested_at        DateTime64(3, 'UTC'),
    host               LowCardinality(String),
    unit               LowCardinality(String),
    syslog_identifier  LowCardinality(String),
    message            String,
    raw                String
) ENGINE = Memory;

CREATE TABLE logs.identity
(
    timestamp    DateTime64(3, 'UTC'),
    ingested_at  DateTime64(3, 'UTC'),
    source       LowCardinality(String),
    event_type   LowCardinality(String),
    realm        LowCardinality(String),
    client_id    String,
    actor_id     String,
    username     String,
    outcome      LowCardinality(String),
    error        LowCardinality(String),
    src_ip       String,
    synthetic    UInt8
) ENGINE = Memory;

-- Kubernetes audit: the fields the RBAC rules read.
CREATE TABLE logs.k8s_audit
(
    timestamp      DateTime64(3, 'UTC'),
    ingested_at    DateTime64(3, 'UTC'),
    stage          LowCardinality(String),
    verb           LowCardinality(String),
    user           String,
    resource       LowCardinality(String),
    subresource    LowCardinality(String),
    namespace      LowCardinality(String),
    name           String,
    response_code  UInt16
) ENGINE = Memory;

-- Daily RBAC snapshot (detection-lab: security/rbac/snapshot.py).
CREATE TABLE logs.rbac_snapshot
(
    snapshot_date  Date,
    taken_at       DateTime64(3, 'UTC'),
    ingested_at    DateTime64(3, 'UTC') DEFAULT now64(3),
    source         LowCardinality(String),
    binding_kind   LowCardinality(String),
    binding        String,
    created        DateTime64(3, 'UTC'),
    subject_kind   LowCardinality(String),
    subject        String,
    role_kind      LowCardinality(String),
    role           String,
    scope          LowCardinality(String),
    powerful       UInt8,
    why            LowCardinality(String),
    role_missing   UInt8
) ENGINE = Memory;

-- Rules read this to skip what they have already alerted on. Empty in tests.
CREATE TABLE logs.alerts
(
    rule_id      String,
    matched      String
) ENGINE = Memory;
