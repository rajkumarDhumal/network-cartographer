-- Migration 5 (Phase 6): device fingerprints and security findings.

-- Latest classification per device (derived, recomputable from observations; algorithm in the payload).
ALTER TABLE core.device ADD COLUMN fingerprint jsonb;

-- One row per distinct condition (key) per network. Status is the owner's decision or the latest check.
CREATE TABLE core.finding (
    id          uuid PRIMARY KEY,
    network_id  uuid        NOT NULL REFERENCES core.network(id),
    key         text        NOT NULL,
    category    text        NOT NULL,
    severity    text        NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high')),
    status      text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    device_id   uuid        REFERENCES core.device(id),
    payload     jsonb       NOT NULL,       -- the latest Finding as produced by the rule
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    UNIQUE (network_id, key)
);
CREATE INDEX finding_network_status ON core.finding (network_id, status, severity);
