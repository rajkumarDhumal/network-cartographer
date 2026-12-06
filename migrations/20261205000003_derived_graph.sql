-- Migration 3: versioned derivations and graph snapshots (plan section 10.1, 10.2).
CREATE SCHEMA IF NOT EXISTS derived;

CREATE TABLE core.algorithm_version (
    id            uuid PRIMARY KEY,
    name          text NOT NULL,
    semver        text NOT NULL,
    git_commit    text,
    params_schema jsonb NOT NULL DEFAULT '{}',
    UNIQUE (name, semver)
);

-- Reproducible derivation: algorithm + params + input window.
CREATE TABLE derived.analysis_run (
    id                   uuid PRIMARY KEY,
    kind                 text        NOT NULL,
    algorithm_version_id uuid        NOT NULL REFERENCES core.algorithm_version(id),
    params               jsonb       NOT NULL DEFAULT '{}',
    params_hash          text        NOT NULL,
    input_spec           jsonb       NOT NULL,   -- network, sessions, observation high-water id
    seed                 bigint,
    status               text        NOT NULL DEFAULT 'completed',
    started_at           timestamptz NOT NULL DEFAULT now(),
    ended_at             timestamptz,
    metrics              jsonb       NOT NULL DEFAULT '{}',
    error                text
);
CREATE INDEX analysis_run_kind_time ON derived.analysis_run (kind, started_at DESC);

CREATE TABLE derived.graph_snapshot (
    id          uuid PRIMARY KEY,
    run_id      uuid        NOT NULL REFERENCES derived.analysis_run(id),
    network_id  uuid        NOT NULL REFERENCES core.network(id),
    projection  text        NOT NULL,
    as_of       timestamptz NOT NULL DEFAULT now(),
    node_count  integer     NOT NULL,
    edge_count  integer     NOT NULL,
    stats       jsonb       NOT NULL DEFAULT '{}',
    notes       jsonb       NOT NULL DEFAULT '[]'
);
CREATE INDEX graph_snapshot_lookup ON derived.graph_snapshot (network_id, projection, as_of DESC);

CREATE TABLE derived.graph_node (
    snapshot_id uuid    NOT NULL REFERENCES derived.graph_snapshot(id) ON DELETE CASCADE,
    node_key    text    NOT NULL,
    kind        text    NOT NULL,
    label       text    NOT NULL,
    parent_key  text,
    ref_id      uuid,
    epistemic   text    NOT NULL,
    confidence  real    NOT NULL,
    attrs       jsonb   NOT NULL DEFAULT '{}',
    metrics     jsonb,
    PRIMARY KEY (snapshot_id, node_key)
);

CREATE TABLE derived.graph_edge (
    snapshot_id uuid    NOT NULL REFERENCES derived.graph_snapshot(id) ON DELETE CASCADE,
    edge_key    text    NOT NULL,
    src_key     text    NOT NULL,
    dst_key     text    NOT NULL,
    kind        text    NOT NULL,
    directed    boolean NOT NULL,
    epistemic   text    NOT NULL,
    confidence  real    NOT NULL,
    label       text,
    method      text    NOT NULL,
    alternatives jsonb  NOT NULL DEFAULT '[]',
    PRIMARY KEY (snapshot_id, edge_key)
);
CREATE INDEX graph_edge_kind ON derived.graph_edge (snapshot_id, kind);

-- Why an edge exists: links to immutable observations.
CREATE TABLE derived.edge_evidence (
    snapshot_id    uuid   NOT NULL,
    edge_key       text   NOT NULL,
    observation_id bigint NOT NULL,
    observed_at    timestamptz NOT NULL,
    role           text   NOT NULL DEFAULT 'supports' CHECK (role IN ('supports', 'contradicts')),
    PRIMARY KEY (snapshot_id, edge_key, observation_id),
    FOREIGN KEY (snapshot_id, edge_key) REFERENCES derived.graph_edge(snapshot_id, edge_key) ON DELETE CASCADE
);
