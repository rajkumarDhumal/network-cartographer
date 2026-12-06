-- Migration 4: user settings (consents such as external lookups) — plan section 14.
CREATE TABLE core.setting (
    key        text PRIMARY KEY,
    value      jsonb       NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
-- Privacy by default: no traffic to third-party services until the user opts in.
INSERT INTO core.setting (key, value) VALUES ('external_lookups', 'false'::jsonb);
