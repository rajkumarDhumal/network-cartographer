-- Network Cartographer — migration 1: foundation schemas (plan §10).
-- core = identities/networks/policy, obs = immutable evidence, ops = audit/jobs.
-- derived and lab schemas arrive with the phases that need them.

CREATE SCHEMA IF NOT EXISTS core;
CREATE SCHEMA IF NOT EXISTS obs;
CREATE SCHEMA IF NOT EXISTS ops;

-- A measuring device (this laptop; later Android).
CREATE TABLE core.observer (
    id           uuid PRIMARY KEY,
    platform     text        NOT NULL,
    os_version   text,
    hostname     text,
    app_version  text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- A network identity ("same network as last week?").
CREATE TABLE core.network (
    id           uuid PRIMARY KEY,
    label        text,
    fingerprint  jsonb       NOT NULL,          -- gateway MAC, SSID hash, subnet, IPv6 prefix
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX network_fingerprint_gin ON core.network USING gin (fingerprint jsonb_path_ops);

-- Consent record per network (plan §14): observe / discover / probe.
CREATE TYPE core.tier AS ENUM ('observe', 'discover', 'probe');
CREATE TABLE core.authorization (
    id            uuid PRIMARY KEY,
    network_id    uuid        NOT NULL REFERENCES core.network(id),
    tier          core.tier   NOT NULL,
    scope_cidrs   cidr[]      NOT NULL DEFAULT '{}',
    rate_limit_pps integer    NOT NULL DEFAULT 50 CHECK (rate_limit_pps BETWEEN 1 AND 1000),
    statement     text        NOT NULL,          -- what the user attested
    granted_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz,
    revoked_at    timestamptz
);
CREATE INDEX authorization_active ON core.authorization (network_id) WHERE revoked_at IS NULL;

-- One observation period.
CREATE TABLE core.session (
    id                 uuid PRIMARY KEY,
    observer_id        uuid        NOT NULL REFERENCES core.observer(id),
    network_id         uuid        REFERENCES core.network(id),
    tier               core.tier   NOT NULL DEFAULT 'observe',
    started_at         timestamptz NOT NULL DEFAULT now(),
    ended_at           timestamptz,
    end_reason         text,
    collector_versions jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX session_network_started ON core.session (network_id, started_at DESC);
-- At most one active session per observer.
CREATE UNIQUE INDEX session_one_active ON core.session (observer_id) WHERE ended_at IS NULL;

-- Generic immutable evidence log, range-partitioned by month on observed_at.
CREATE TABLE obs.observation (
    id               bigint GENERATED ALWAYS AS IDENTITY,
    observation_ulid uuid        NOT NULL,
    session_id       uuid        NOT NULL,
    observer_id      uuid        NOT NULL,
    observed_at      timestamptz NOT NULL,
    ingested_at      timestamptz NOT NULL DEFAULT now(),
    kind             text        NOT NULL,
    method           text        NOT NULL,
    passive          boolean     NOT NULL,
    collector        text        NOT NULL,
    collector_version text       NOT NULL,
    payload_schema   smallint    NOT NULL,
    payload          jsonb       NOT NULL,
    privacy_class    text        NOT NULL,
    PRIMARY KEY (id, observed_at),
    UNIQUE (observation_ulid, observed_at)           -- idempotent ingest
) PARTITION BY RANGE (observed_at);
CREATE INDEX observation_session_kind_time ON obs.observation (session_id, kind, observed_at);
CREATE INDEX observation_time_brin ON obs.observation USING brin (observed_at);

-- Catch-all partition so ingest never fails; monthly partitions are created by the app.
CREATE TABLE obs.observation_default PARTITION OF obs.observation DEFAULT;

-- Observations are immutable: forbid UPDATE (DELETE allowed only for retention jobs).
CREATE FUNCTION obs.forbid_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'obs.observation is append-only';
END $$;
CREATE TRIGGER observation_no_update BEFORE UPDATE ON obs.observation
    FOR EACH ROW EXECUTE FUNCTION obs.forbid_update();

-- Audit log of every active action and policy change.
CREATE TABLE ops.audit_log (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    actor   text        NOT NULL,
    action  text        NOT NULL,
    target  text,
    scope   text,
    tier    core.tier,
    count   integer,
    outcome text,
    details jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at ON ops.audit_log (at DESC);
