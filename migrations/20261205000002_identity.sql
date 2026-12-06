-- Migration 2: identifiers, device hypotheses and reversible identity links (plan section 10.1, 10.3).

-- A distinct identifying value. Network-scoped for local identifiers (IPs, MACs, names).
CREATE TABLE core.identifier (
    id          uuid PRIMARY KEY,
    kind        text        NOT NULL,   -- mac | ipv4 | ipv6 | hostname | mdns_name | nbns_name | ssdp_udn | ...
    value       text        NOT NULL,
    network_id  uuid        REFERENCES core.network(id),
    attributes  jsonb       NOT NULL DEFAULT '{}',
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (kind, value, network_id)
);

-- Device = hypothesis that several identifiers belong to one physical device.
CREATE TABLE core.device (
    id           uuid PRIMARY KEY,
    network_id   uuid        NOT NULL REFERENCES core.network(id),
    status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'merged', 'retired')),
    label        text,                       -- user-provided
    display_name text        NOT NULL,
    attributes   jsonb       NOT NULL DEFAULT '{}',
    seen_by      text[]      NOT NULL DEFAULT '{}',
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX device_network_status ON core.device (network_id, status, last_seen DESC);

-- Time-bounded, reversible assertion "identifier belongs to device". Never deleted.
CREATE TABLE core.device_identifier_link (
    id             uuid PRIMARY KEY,
    device_id      uuid        NOT NULL REFERENCES core.device(id),
    identifier_id  uuid        NOT NULL REFERENCES core.identifier(id),
    valid_during   tstzrange   NOT NULL DEFAULT tstzrange(now(), NULL),
    confidence     real        NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    method         text        NOT NULL,
    superseded_by  uuid        REFERENCES core.device_identifier_link(id),
    user_confirmed boolean     NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX link_identifier_active ON core.device_identifier_link (identifier_id) WHERE superseded_by IS NULL AND upper_inf(valid_during);
CREATE INDEX link_device ON core.device_identifier_link (device_id);

-- User decisions (label, merge, split, confirm) are evidence too.
CREATE TABLE core.identity_decision (
    id          uuid PRIMARY KEY,
    action      text        NOT NULL,
    device_ids  uuid[]      NOT NULL,
    details     jsonb       NOT NULL DEFAULT '{}',
    decided_at  timestamptz NOT NULL DEFAULT now()
);

-- Fast lookup of probe evidence by target address (sightings).
CREATE INDEX observation_probe_target ON obs.observation ((payload->>'target'), observed_at DESC) WHERE kind = 'probe_result';
