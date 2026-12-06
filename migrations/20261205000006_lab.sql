-- Migration 6 (Phase 8): synthetic research lab registry. Isolated from real evidence: nothing in `lab`
-- references `obs`/`core`, and simulated observations are replayed into a separate database.
CREATE SCHEMA IF NOT EXISTS lab;

CREATE TABLE lab.experiment (
    id             uuid PRIMARY KEY,
    name           text        NOT NULL,
    kind           text        NOT NULL,
    seed           bigint      NOT NULL,
    manifest       jsonb       NOT NULL,
    manifest_hash  text        NOT NULL,
    status         text        NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    started_at     timestamptz NOT NULL,
    finished_at    timestamptz,
    output_hash    text,
    -- Full ExperimentResult once finished (metrics, calibration, tables, notes).
    result         jsonb,
    -- Set for re-runs: the experiment whose output this one must reproduce.
    rerun_of       uuid REFERENCES lab.experiment(id)
);
CREATE INDEX lab_experiment_started ON lab.experiment (started_at DESC);
CREATE INDEX lab_experiment_manifest ON lab.experiment (manifest_hash);
